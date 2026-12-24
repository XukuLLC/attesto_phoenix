defmodule AttestoPhoenix.Controller.AuthorizeControllerTest.TenantRouter do
  @moduledoc false
  use Phoenix.Router

  alias AttestoPhoenix.Controller.AuthorizeController

  scope "/:tenant" do
    get("/oauth/authorize", AuthorizeController, :authorize)
  end
end

defmodule AttestoPhoenix.Controller.AuthorizeControllerTest do
  @moduledoc """
  Tests for the authorization endpoint (RFC 6749 §3.1, OIDC Core §3.1.2).

  The route is not mounted yet, so the controller action is exercised directly
  against a built `Plug.Conn`. Host policy (client lookup, registered redirect
  URIs, login, consent, code persistence) is supplied through stub callbacks on
  `AttestoPhoenix.Config`, exactly as a real deployment would wire it.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Phoenix.ConnTest
  import Plug.Conn

  alias __MODULE__.TenantRouter
  alias Attesto.AuthorizationCode
  alias Attesto.RequestObject.Policy
  alias AttestoPhoenix.AuthorizationCodePrivateContext, as: PrivateContext
  alias AttestoPhoenix.ClientIdMetadata.FlowControl
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.ConsentGrant
  alias AttestoPhoenix.Controller.AuthorizeController
  alias AttestoPhoenix.Interaction
  alias AttestoPhoenix.Interaction.BrowserBinding
  alias AttestoPhoenix.Store.EctoConsentGrantStore, as: Grants
  alias AttestoPhoenix.Store.EctoPARStore
  alias AttestoPhoenix.Store.PAR.ETS
  alias AttestoPhoenix.Store.PAR.ETS, as: PARStore
  alias AttestoPhoenix.TestRepo
  alias Ecto.Adapters.SQL.Sandbox

  # A PAR store that resolves (fetch) normally but whose single-use claim (take)
  # always loses - simulating a concurrent completion (on another node) that
  # consumed the reference first. Used to exercise the atomic single-use gate in
  # `issue_and_redirect/6` without orchestrating a real race.
  alias Plug.Conn.WrapperError

  defmodule TakeLosesPARStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    defdelegate put(request_uri, params, ttl_seconds), to: ETS

    @impl true
    defdelegate fetch(request_uri), to: ETS

    @impl true
    def take(_request_uri), do: :error
  end

  defmodule TakeFaultsPARStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    defdelegate put(request_uri, params, ttl_seconds), to: ETS

    @impl true
    defdelegate fetch(request_uri), to: ETS

    @impl true
    def take(_request_uri), do: {:error, :store_unavailable}
  end

  defmodule TakenBeforeReplacePARStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    defdelegate put(key, value, ttl), to: ETS
    @impl true
    defdelegate take(key), to: ETS
    @impl true
    defdelegate replace(key, value), to: ETS

    @impl true
    def fetch(key), do: ETS.take(key)
  end

  # A fixed S256 PKCE pair (RFC 7636 §4.2): the challenge is the
  # BASE64URL-no-pad encoding of SHA-256(verifier). Computed inline here (the
  # transform is fixed by the RFC) so the test does not depend on a core helper.
  @code_verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @code_challenge Base.url_encode64(:crypto.hash(:sha256, @code_verifier), padding: false)
  @redirect_uri "https://client.example.com/callback"
  @client_id "test-client"

  # RFC 8252: an installed native app registering loopback redirect URIs. The
  # registered port is irrelevant under §7.3 - the app binds an ephemeral one at
  # runtime - so it is registered as 0 by convention. Both loopback families are
  # registered, because which one the app can bind depends on the device's
  # networking stack.
  @native_client_id "native-client"
  @native_loopback_uri "http://127.0.0.1:0/cb"
  @native_loopback_uri_v6 "http://[::1]:0/cb"

  # OP-only HMAC key for the login-bound, OP-owned browser-state value
  # (Session Management 1.0 §3.2). Required whenever session management is on.
  @browser_state_secret :crypto.strong_rand_bytes(32)

  # The default browser-state cookie is `__Host-` prefixed so a sibling/parent-
  # domain origin cannot inject or shadow it.
  @browser_state_cookie "__Host-attesto_op_browser_state"

  # The login binding the controller derives from the authenticate stub's
  # subject + auth_time (+ sid): "subject\nauth_time\nsid".
  @established_binding "user-42\n1700000000\n"

  defmodule TestStore do
    use Attesto.Test.CodeStoreAgent
  end

  setup do
    {:ok, _} = start_supervised(%{id: TestStore, start: {TestStore, :start_link, []}})

    config = base_config()

    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)
    Application.put_env(:attesto_phoenix, AttestoPhoenix.Config, config)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, AttestoPhoenix.Config)
      Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    %{config: config}
  end

  defp base_config(overrides \\ []) do
    Keyword.merge(
      [
        issuer: "https://issuer.example.com",
        audience: "https://issuer.example.com",
        keystore: __MODULE__.TestKeystore,
        repo: __MODULE__.NoRepo,
        load_client: &__MODULE__.load_client/1,
        verify_dummy_client_secret: fn _secret -> false end,
        verify_client_secret: &__MODULE__.verify_secret/2,
        load_principal: &__MODULE__.load_principal/1,
        client_id: &__MODULE__.client_id/1,
        client_redirect_uris: &__MODULE__.client_redirect_uris/1,
        client_native?: &__MODULE__.client_native?/1,
        authenticate_resource_owner: &__MODULE__.authenticate/3,
        consent: &__MODULE__.consent/3,
        code_store: TestStore,
        authorization_code_ttl: 60,
        require_https: true,
        # The scope policy runs at this endpoint; without a catalog (or a host
        # policy) every requested scope would be refused.
        scopes_supported: ~w(openid profile email address phone offline_access),
        # A real AS configures principal kinds; needed for the derived
        # Attesto.Config when the authorization endpoint signs JARM responses.
        principal_kinds: [Attesto.PrincipalKind.new("user", "usr_")]
      ],
      overrides
    )
  end

  # `:authorization_code_private_context` is only valid alongside a completion
  # callback, so the issuance tests pair it with a pass-through.
  defp passthrough_completion(_context, continuation), do: continuation.()

  defp put_config(overrides) do
    Application.put_env(:attesto_phoenix, AttestoPhoenix.Config, base_config(overrides))
  end

  defp valid_params(extra \\ %{}) do
    Map.merge(
      %{
        "response_type" => "code",
        "client_id" => @client_id,
        "redirect_uri" => @redirect_uri,
        "scope" => "openid profile",
        "state" => "xyz",
        "nonce" => "n-0S6_WzA2Mj",
        "code_challenge" => @code_challenge,
        "code_challenge_method" => "S256"
      },
      extra
    )
  end

  defp signed_request_object(overrides) do
    request_key = JOSE.JWK.generate_key({:ec, "P-256"})
    {_kty, public_jwk} = JOSE.JWK.to_public_map(request_key)
    client_jwk = Map.merge(public_jwk, %{"kid" => "authorization-request-key", "alg" => "ES256"})
    now = System.system_time(:second)

    claims =
      valid_params()
      |> Map.merge(%{
        "iss" => @client_id,
        "aud" => "https://issuer.example.com",
        "nbf" => now,
        "exp" => now + 300
      })
      |> Map.merge(overrides)

    header = %{
      "alg" => "ES256",
      "kid" => "authorization-request-key",
      "typ" => "oauth-authz-req+jwt"
    }

    {_header, request} = request_key |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    {request, client_jwk}
  end

  defp call(params, opts \\ []) do
    conn = build_conn() |> Map.put(:scheme, :https) |> with_config()

    conn =
      case Keyword.get(opts, :user_agent) do
        nil -> conn
        user_agent -> put_req_header(conn, "user-agent", user_agent)
      end

    AuthorizeController.authorize(conn, params)
  end

  defp with_config(conn) do
    put_private(
      conn,
      :attesto_phoenix_config,
      Config.new(Application.fetch_env!(:attesto_phoenix, Config))
    )
  end

  defp location(conn) do
    conn |> get_resp_header("location") |> List.first()
  end

  defp location_query(conn) do
    conn
    |> location()
    |> URI.parse()
    |> Map.get(:query)
    |> case do
      nil -> %{}
      query -> URI.decode_query(query)
    end
  end

  # Verify a JARM response JWT the way a client would: strictly, against the
  # authorization server's signing key (TestKeystore is RSA/RS256), returning
  # the claims.
  defp decode_jarm(jwt) do
    jwk = __MODULE__.TestKeystore.signing_pem() |> Attesto.Key.jwk()

    assert {true, %JOSE.JWT{fields: claims}, %JOSE.JWS{}} =
             JOSE.JWT.verify_strict(jwk, ["RS256"], jwt)

    claims
  end

  # ── Valid flow ───────────────────────────────────────────────────────────

  describe "valid authorization request" do
    test "issues a code and 302-redirects to the redirect_uri with code+state" do
      conn = call(valid_params())

      assert conn.status == 302
      query = location_query(conn)

      assert location(conn) =~ @redirect_uri
      assert is_binary(query["code"])
      assert query["state"] == "xyz"
    end

    test "the issued code is redeemable and carries nonce + auth_time/acr/amr claims" do
      conn = call(valid_params())
      code = location_query(conn)["code"]

      # The stored code carries the OIDC claims the token endpoint needs to mint
      # the ID token (OIDC Core §3.1.3.6).
      record = TestStore.peek(code)
      assert record.data.claims["nonce"] == "n-0S6_WzA2Mj"
      assert record.data.claims["auth_time"] == 1_700_000_000
      assert record.data.claims["acr"] == "urn:mace:incommon:iap:silver"
      assert record.data.claims["amr"] == ["pwd"]

      # And it redeems against the same PKCE verifier and redirect_uri.
      assert {:ok, grant} =
               AuthorizationCode.redeem(TestStore, code, %{
                 redirect_uri: @redirect_uri,
                 code_verifier: @code_verifier,
                 client_id: @client_id
               })

      assert grant.subject == "user-42"
      assert grant.scope == ["openid", "profile"]
    end

    test "an absent private-context hook preserves the ordinary stored record" do
      conn = call(valid_params(%{"authorization_code_private_context" => "client-controlled"}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, PrivateContext.claims_key())
      refute Map.has_key?(record.data.claims, "authorization_code_private_context")
    end

    test "the host attaches bounded private context from trusted authorization state" do
      test_pid = self()

      put_config(
        authorization_code_completion: &passthrough_completion/2,
        authorization_code_private_context: fn context ->
          send(test_pid, {:private_context_issuance, context})
          %{"security_epoch" => 42}
        end
      )

      conn = call(valid_params(%{"authorization_code_private_context" => "client-controlled"}))
      code = location_query(conn)["code"]
      record = TestStore.peek(code)

      assert_receive {:private_context_issuance,
                      %{client_id: @client_id, subject: "user-42", family_id: family_id} = context}

      # The authorized identifiers, the host's own authentication map and the
      # validated scope and resource - no raw request params, no secrets.
      assert context |> Map.keys() |> Enum.sort() ==
               [:authentication, :client_id, :family_id, :resource, :scope, :subject]

      assert %{subject: "user-42", auth_time: 1_700_000_000, amr: ["pwd"]} = context.authentication
      assert context.scope == record.data.scope
      assert context.resource == record.data.resource
      assert family_id == record.data.family_id

      # Core admits no sibling key beside the nine canonical ones, so the value
      # rides inside claims under the reserved key.
      assert record.data.claims[PrivateContext.claims_key()] == %{"security_epoch" => 42}
      refute Map.has_key?(record.data, :attesto_phoenix_private_context)
      refute Map.has_key?(record.data.claims, "security_epoch")
    end

    test "a private context the claims column cannot round-trip fails before a code is returned" do
      # Atom keys, invalid UTF-8, a float, unencodable terms, and ordinary
      # Elixir structs all fail the portable-JSON-object contract the claims
      # column requires. None may yield a code: the completion callback would
      # demand state that was never stored. Keep the values out of diagnostics.
      for invalid <- [
            %{security_epoch: 42},
            %{"invalid_utf8" => <<255>>},
            %{"ratio" => 1.5},
            %{"nested" => %{"value" => {:not, :json}}},
            %{"payload" => String.duplicate("x", 4_097)},
            Date.utc_today(),
            DateTime.utc_now(),
            Decimal.new("1.25"),
            MapSet.new(["private-value"])
          ] do
        put_config(
          authorization_code_completion: &passthrough_completion/2,
          authorization_code_private_context: fn _context -> invalid end
        )

        log =
          capture_log(
            [
              format: "$message $metadata\n",
              metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
            ],
            fn ->
              conn = call(valid_params())
              query = location_query(conn)

              assert query["error"] == "server_error"
              refute Map.has_key?(query, "code")
              refute inspect(query) =~ inspect(invalid)
            end
          )

        assert log =~ "authorization code private context rejected"
        refute log =~ "authorization code claims rejected"
        refute log =~ inspect(invalid)
      end
    end

    test "invalid combined code claims are logged as claims rejection" do
      put_config(
        authorization_code_completion: &passthrough_completion/2,
        authorization_code_private_context: fn _context -> %{"security_epoch" => 42} end,
        authenticate_resource_owner: fn _conn, _request, _auth_opts ->
          {:authenticated, %{subject: "user-42", acr: %{invalid: :term}}}
        end
      )

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            conn = call(valid_params())
            query = location_query(conn)

            assert query["error"] == "server_error"
            refute Map.has_key?(query, "code")
          end
        )

      assert log =~
               "authorization code claims rejected after private context insertion: combined claims are not portable"

      refute log =~ "authorization code private context rejected"
    end

    test "the issued code preserves the OIDC claims request object" do
      put_config(claims_parameter_supported: true)

      claims = %{"userinfo" => %{"name" => %{"essential" => true}}}
      conn = call(valid_params(%{"claims" => JSON.encode!(claims)}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      assert record.data.claims["claims"] == claims
    end

    test "the issued code omits the claims request object when the parameter is not supported" do
      claims = %{"userinfo" => %{"name" => %{"essential" => true}}}
      conn = call(valid_params(%{"claims" => JSON.encode!(claims)}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, "claims")
    end

    test "preserves an existing query component in the redirect_uri" do
      put_config(client_redirect_uris: fn _ -> ["https://client.example.com/cb?ui=1"] end)

      conn = call(valid_params(%{"redirect_uri" => "https://client.example.com/cb?ui=1"}))

      assert conn.status == 302
      query = location_query(conn)
      assert query["ui"] == "1"
      assert is_binary(query["code"])
    end

    test "a registered response parameter is replaced, never duplicated, on success and error" do
      registered = "https://client.example.com/cb?state=static&code=old&ui=1&ui=2&error=x"
      put_config(client_redirect_uris: fn _ -> [registered] end)

      conn = call(valid_params(%{"redirect_uri" => registered, "state" => "real"}))
      assert conn.status == 302
      %URI{query: query} = conn |> location() |> URI.parse()
      pairs = URI.query_decoder(query) |> Enum.to_list()
      assert Enum.filter(pairs, &match?({"state", _}, &1)) == [{"state", "real"}]
      assert [{"code", code}] = Enum.filter(pairs, &match?({"code", _}, &1))
      assert code != "old"
      assert Enum.filter(pairs, &match?({"ui", _}, &1)) == [{"ui", "1"}, {"ui", "2"}]
      refute Enum.any?(pairs, &match?({"error", _}, &1))

      put_config(
        client_redirect_uris: fn _ -> [registered] end,
        consent: fn _conn, _request, _subject -> {:denied, :user_denied} end
      )

      denied = call(valid_params(%{"redirect_uri" => registered, "state" => "real"}))
      %URI{query: query} = denied |> location() |> URI.parse()
      pairs = URI.query_decoder(query) |> Enum.to_list()
      assert Enum.filter(pairs, &match?({"state", _}, &1)) == [{"state", "real"}]
      assert Enum.filter(pairs, &match?({"error", _}, &1)) == [{"error", "access_denied"}]
      refute Enum.any?(pairs, &match?({"code", _}, &1))
      assert Enum.filter(pairs, &match?({"ui", _}, &1)) == [{"ui", "1"}, {"ui", "2"}]
    end

    test "omits state when the request carried none" do
      conn = valid_params(%{}) |> Map.delete("state") |> call()

      assert conn.status == 302
      refute Map.has_key?(location_query(conn), "state")
    end

    test "includes RFC 9207 iss in successful query, form_post, and JARM authorization responses by default" do
      query_conn = call(valid_params())
      assert query_conn.status == 302
      assert location_query(query_conn)["iss"] == "https://issuer.example.com"

      form_conn = call(valid_params(%{"response_mode" => "form_post"}))
      assert form_conn.status == 200
      assert form_conn.resp_body =~ ~s(name="iss" value="https://issuer.example.com")

      jarm_conn = call(valid_params(%{"response_mode" => "query.jwt"}))
      assert jarm_conn.status == 302
      claims = decode_jarm(location_query(jarm_conn)["response"])
      assert claims["iss"] == "https://issuer.example.com"
    end
  end

  # ── JARM (FAPI 2.0 Message Signing §5.4) ─────────────────────────────────

  describe ":response_modes_supported" do
    test "a response_mode outside the configured list is a redirectable invalid_request" do
      put_config(response_modes_supported: ["query", "query.jwt"])

      conn = call(valid_params(%{"response_mode" => "form_post.jwt"}))

      assert conn.status == 302
      assert location_query(conn)["error"] == "invalid_request"
      refute Map.has_key?(location_query(conn), "code")

      assert is_binary(location_query(call(valid_params()))["code"])
      assert is_binary(location_query(call(valid_params(%{"response_mode" => "query.jwt"})))["response"])
    end

    test "leaving query out makes an explicit JARM mode mandatory" do
      put_config(response_modes_supported: ["query.jwt"])

      assert location_query(call(valid_params()))["error"] == "invalid_request"
      assert is_binary(location_query(call(valid_params(%{"response_mode" => "query.jwt"})))["response"])
    end
  end

  describe "JARM response modes" do
    test "query.jwt returns a single signed response JWT, not plain code/state" do
      conn = call(valid_params(%{"response_mode" => "query.jwt"}))

      assert conn.status == 302
      query = location_query(conn)

      # Only `response` is in the query; code/state/iss ride inside the JWT.
      assert is_binary(query["response"])
      refute Map.has_key?(query, "code")
      refute Map.has_key?(query, "state")

      claims = decode_jarm(query["response"])
      assert claims["iss"] == "https://issuer.example.com"
      assert claims["aud"] == @client_id
      assert is_binary(claims["code"])
      assert claims["state"] == "xyz"
      assert is_integer(claims["exp"])
    end

    test "the `jwt` shorthand resolves to query.jwt for the code flow (JARM §2.3.2)" do
      conn = call(valid_params(%{"response_mode" => "jwt"}))

      assert conn.status == 302
      query = location_query(conn)
      assert is_binary(query["response"])
      assert decode_jarm(query["response"])["code"] |> is_binary()
    end

    test "fragment.jwt delivers the response JWT in the URL fragment" do
      conn = call(valid_params(%{"response_mode" => "fragment.jwt"}))

      assert conn.status == 302
      fragment = conn |> location() |> URI.parse() |> Map.get(:fragment)
      assert %{"response" => jwt} = URI.decode_query(fragment)
      assert decode_jarm(jwt)["code"] |> is_binary()
    end

    test "form_post.jwt renders an auto-submitting HTML form posting the response" do
      conn = call(valid_params(%{"response_mode" => "form_post.jwt"}))

      assert conn.status == 200
      assert get_resp_header(conn, "content-type") == ["text/html; charset=utf-8"]
      assert conn.resp_body =~ ~s(method="post")
      assert conn.resp_body =~ ~s(action="https://client.example.com/callback")
      assert conn.resp_body =~ ~s(name="response")
      assert [csp] = get_resp_header(conn, "content-security-policy")
      assert csp =~ "form-action https: http:"
      assert csp =~ "base-uri 'none'"
      assert [_, jwt] = Regex.run(~r/name="response" value="([^"]+)"/, conn.resp_body)
      assert decode_jarm(jwt)["code"] |> is_binary()
    end

    test "form_post.jwt is not cacheable" do
      conn = call(valid_params(%{"response_mode" => "form_post.jwt"}))
      assert get_resp_header(conn, "cache-control") == ["no-store"]
    end

    test "a redirectable error is itself returned as a signed JWT under query.jwt" do
      # An invalid scope token is a redirectable invalid_scope; under a JARM mode
      # the error must be returned as a signed response JWT, not plain params.
      conn = call(valid_params(%{"response_mode" => "query.jwt", "scope" => ~s(open"id)}))

      assert conn.status == 302
      query = location_query(conn)
      assert is_binary(query["response"])
      refute Map.has_key?(query, "error")

      claims = decode_jarm(query["response"])
      assert claims["error"] == "invalid_scope"
      assert claims["aud"] == @client_id
      assert claims["state"] == "xyz"
    end
  end

  # ── Client ID Metadata Documents - CIMD (draft-ietf-oauth-client-id-metadata-document-03) ──
  #
  # The authorization endpoint resolves a CIMD `client_id` URL through the
  # configured fetcher + cache instead of the host `:load_client` registry. A
  # STUB fetcher (no socket / no SSRF) serves a canned document, and the
  # per-node `AttestoPhoenix.ClientIdMetadata.Cache.ETS` is the cache; the
  # assertions cover the §11 integration cases - a CIMD `client_id` issues a
  # code, a `redirect_uri` not in the document is rejected, and a non-same-origin
  # `redirect_uri` is rejected when same-origin is enforced.
  describe "CIMD client_id resolution" do
    alias AttestoPhoenix.ClientIdMetadata.Cache.ETS, as: CimdETS

    @cimd_client_id "https://app.example/clients/metadata.json"
    @cimd_redirect_uri "https://app.example/cb"

    defmodule StubFetcher do
      @moduledoc false
      @behaviour AttestoPhoenix.ClientIdMetadata.Fetcher

      def script(url, result) do
        Agent.update(__MODULE__, &Map.put(&1, url, result))
      end

      @impl true
      def fetch(url, _opts) do
        Agent.get(__MODULE__, &Map.fetch!(&1, url))
      end
    end

    setup do
      {:ok, _} =
        start_supervised(%{
          id: StubFetcher,
          start: {Agent, :start_link, [fn -> %{} end, [name: StubFetcher]]}
        })

      fc = start_supervised!({FlowControl, []})
      Process.put(:cimd_flow_control_server, fc)
      :ok
    end

    defp cimd_config(overrides \\ []) do
      Keyword.merge(
        [
          enabled: true,
          fetcher: StubFetcher,
          cache: CimdETS,
          flow_control_server: Process.get(:cimd_flow_control_server)
        ],
        overrides
      )
    end

    defp cimd_doc(extra \\ %{}) do
      Map.merge(
        %{
          "client_id" => @cimd_client_id,
          "redirect_uris" => [@cimd_redirect_uri],
          "token_endpoint_auth_method" => "none",
          "grant_types" => ["authorization_code"],
          "response_types" => ["code"]
        },
        extra
      )
    end

    # A unique CIMD client_id per test so the node-wide ETS cache never carries
    # an entry from one test into another.
    defp unique_cimd_client_id do
      "https://app.example/clients/#{System.unique_integer([:positive])}/metadata.json"
    end

    defp script_doc(client_id, doc) do
      body = JSON.encode!(Map.put(doc, "client_id", client_id))
      StubFetcher.script(client_id, {:ok, %{body: body, cache_control: []}})
    end

    # A CIMD client that is an installed native app. The document shape is the
    # one Claude Code publishes at
    # https://claude.ai/oauth/claude-code-client-metadata: an https client_id,
    # PORTLESS loopback redirect URIs, and `none` auth. The CLI binds an
    # ephemeral port at runtime, so the request URI carries a port the document
    # cannot have declared.
    #
    # Both defaults used to refuse this. Same-origin is unsatisfiable for it by
    # construction (an https client_id can never share an origin with
    # http://127.0.0.1), and CIMD was hardcoded to exact matching, so the
    # ephemeral port failed too.
    test "a native CIMD client completes the flow on an ephemeral loopback port" do
      client_id = unique_cimd_client_id()

      script_doc(
        client_id,
        cimd_doc(%{"redirect_uris" => ["http://localhost/callback", "http://127.0.0.1/callback"]})
      )

      put_config(client_id_metadata: cimd_config())

      # Everything at its default: same-origin required, loopback allowance on.
      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "http://127.0.0.1:51353/callback"
          })
        )

      assert conn.status == 302,
             "expected the native CIMD client to be served, got: #{conn.resp_body}"

      assert location(conn) =~ "http://127.0.0.1:51353/callback"
      assert is_binary(location_query(conn)["code"])
    end

    # The exemption is scoped to loopback: an https redirect from a CIMD
    # document is still held to same origin, which is where the check's
    # anti-impersonation value actually lies.
    test "an https redirect from a CIMD document is still held to same origin" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc(%{"redirect_uris" => ["https://elsewhere.example/cb"]}))
      put_config(client_id_metadata: cimd_config())

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "https://elsewhere.example/cb"
          })
        )

      assert conn.status == 400
      assert location(conn) == nil
    end

    # The same-origin check compares ORIGINS, so it is only as good as the
    # agreement between the parser that decides and the browser that navigates.
    # `https://evil.example\@app.example/cb` reads as host `app.example` under
    # RFC 3986 and as `evil.example` under WHATWG, so approving it would send
    # the code off-origin. The document carrying it is refused outright, which
    # keeps the URI out of the registered set the check ever runs against.
    test "a CIMD document declaring a parser-ambiguous redirect URI is refused" do
      client_id = unique_cimd_client_id()
      ambiguous = "https://evil.example\\@#{URI.parse(client_id).host}/cb"

      script_doc(client_id, cimd_doc(%{"redirect_uris" => [ambiguous]}))
      put_config(client_id_metadata: cimd_config())

      conn = call(valid_params(%{"client_id" => client_id, "redirect_uri" => ambiguous}))

      assert conn.status == 400

      assert location(conn) == nil,
             "an ambiguous redirect URI must never become a redirect target"
    end

    # The same-origin requirement gates the redirect URI itself, so it has to be
    # settled before ANY response travels there. A request that fails ordinary
    # validation (here: mandatory PKCE) must not short-circuit ahead of the gate
    # and carry a redirectable error cross-origin.
    test "a validation error does not escape cross-origin ahead of the same-origin check" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc(%{"redirect_uris" => ["https://elsewhere.example/cb"]}))
      put_config(client_id_metadata: cimd_config())

      conn =
        valid_params(%{
          "client_id" => client_id,
          "redirect_uri" => "https://elsewhere.example/cb"
        })
        |> Map.drop(["code_challenge", "code_challenge_method"])
        |> call()

      assert conn.status == 400

      assert location(conn) == nil,
             "an error must not be redirected to a URI the origin check refuses"
    end

    test "a signed request object's error destination is checked instead of the outer redirect URI" do
      client_id = unique_cimd_client_id()
      same_origin = "https://#{URI.parse(client_id).host}/cb"
      cross_origin = "https://elsewhere.example/cb"
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {_kty, public_jwk} = JOSE.JWK.to_public_map(request_key)
      public_jwk = Map.merge(public_jwk, %{"kid" => "request-key", "alg" => "ES256"})

      script_doc(
        client_id,
        cimd_doc(%{
          "redirect_uris" => [same_origin, cross_origin],
          "jwks" => %{"keys" => [public_jwk]}
        })
      )

      put_config(client_id_metadata: cimd_config())

      claims = %{
        "iss" => client_id,
        "aud" => "https://issuer.example.com",
        "client_id" => client_id,
        "redirect_uri" => cross_origin,
        "response_type" => "code",
        "scope" => "openid",
        "state" => "signed-state",
        "nonce" => "signed-nonce"
      }

      header = %{"alg" => "ES256", "kid" => "request-key", "typ" => "oauth-authz-req+jwt"}
      {_header, request} = request_key |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()

      conn =
        call(%{
          "client_id" => client_id,
          "redirect_uri" => same_origin,
          "request" => request
        })

      assert conn.status == 400
      assert location(conn) == nil
    end

    # The converse: when the origin check passes, an ordinary validation failure
    # is still redirectable. The fix orders the gate ahead of the error, it does
    # not turn every error into a direct one.
    test "a validation error for a same-origin redirect stays redirectable" do
      client_id = unique_cimd_client_id()
      same_origin = "https://#{URI.parse(client_id).host}/cb"

      script_doc(client_id, cimd_doc(%{"redirect_uris" => [same_origin]}))
      put_config(client_id_metadata: cimd_config())

      conn =
        valid_params(%{"client_id" => client_id, "redirect_uri" => same_origin})
        |> Map.drop(["code_challenge", "code_challenge_method"])
        |> call()

      assert conn.status == 302
      assert location(conn) =~ same_origin
      assert location_query(conn)["error"] == "invalid_request"
    end

    # §8.3: the literal IP is required. A document declaring only the localhost
    # NAME gets neither the same-origin exemption nor port flexibility.
    test "a localhost-only CIMD document is still refused" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc(%{"redirect_uris" => ["http://localhost/callback"]}))
      put_config(client_id_metadata: cimd_config())

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "http://localhost:51353/callback"
          })
        )

      assert conn.status == 400
      assert location(conn) == nil
    end

    # Claude Code requests the LOCALHOST member of its document, not the IP
    # literal, so the strict default refuses it (the test above). The opt-in
    # has to carry the whole flow: the match (port flexibility for the name),
    # the native signal (a localhost URI counts as declaring loopback), and the
    # same-origin exemption (a localhost redirect is exempt like the literals).
    test "the localhost opt-in serves Claude Code's actual request shape" do
      client_id = unique_cimd_client_id()

      script_doc(
        client_id,
        cimd_doc(%{"redirect_uris" => ["http://localhost/callback", "http://127.0.0.1/callback"]})
      )

      put_config(
        client_id_metadata: cimd_config(),
        native_apps: [loopback_include_localhost: true]
      )

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "http://localhost:3118/callback"
          })
        )

      assert conn.status == 302,
             "expected the localhost loopback flow to be served, got: #{conn.resp_body}"

      assert location(conn) =~ "http://localhost:3118/callback"
      assert is_binary(location_query(conn)["code"])
    end

    test "the localhost opt-in serves a localhost-ONLY document too" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc(%{"redirect_uris" => ["http://localhost/callback"]}))

      put_config(
        client_id_metadata: cimd_config(),
        native_apps: [loopback_include_localhost: true]
      )

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "http://localhost:51353/callback"
          })
        )

      assert conn.status == 302
      assert location(conn) =~ "http://localhost:51353/callback"
    end

    test "the loopback kill switch disables the localhost same-origin exemption" do
      client_id = unique_cimd_client_id()
      redirect_uri = "http://localhost:51353/callback"
      script_doc(client_id, cimd_doc(%{"redirect_uris" => [redirect_uri]}))

      put_config(
        client_id_metadata: cimd_config(),
        native_apps: [loopback_redirect: false, loopback_include_localhost: true]
      )

      conn = call(valid_params(%{"client_id" => client_id, "redirect_uri" => redirect_uri}))

      assert conn.status == 400
      assert location(conn) == nil
    end

    test "the kill switch preserves the exact IP-literal same-origin exemption" do
      client_id = unique_cimd_client_id()
      redirect_uri = "http://127.0.0.1:51353/callback"
      script_doc(client_id, cimd_doc(%{"redirect_uris" => [redirect_uri]}))

      put_config(
        client_id_metadata: cimd_config(),
        native_apps: [loopback_redirect: false, loopback_include_localhost: true]
      )

      conn = call(valid_params(%{"client_id" => client_id, "redirect_uri" => redirect_uri}))

      assert conn.status == 302
      assert location(conn) =~ redirect_uri
      assert is_binary(location_query(conn)["code"])
    end

    # The opt-in widens which hosts count as loopback, nothing else: an https
    # redirect from a CIMD document is still held to same origin, and a
    # lookalike host gets neither port flexibility nor the exemption.
    test "the localhost opt-in does not widen anything but the name" do
      client_id = unique_cimd_client_id()

      script_doc(
        client_id,
        cimd_doc(%{
          "redirect_uris" => [
            "https://elsewhere.example/cb",
            "http://localhost.evil.example/callback"
          ]
        })
      )

      put_config(
        client_id_metadata: cimd_config(),
        native_apps: [loopback_include_localhost: true]
      )

      cross_origin =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "https://elsewhere.example/cb"
          })
        )

      assert cross_origin.status == 400

      lookalike =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "http://localhost.evil.example:3118/callback"
          })
        )

      assert lookalike.status == 400
    end

    test "resolves a CIMD client_id and issues a code" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc())
      put_config(client_id_metadata: cimd_config())

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => @cimd_redirect_uri}))

      assert conn.status == 302
      query = location_query(conn)
      assert location(conn) =~ @cimd_redirect_uri
      assert is_binary(query["code"])

      # The issued code is bound to the CIMD URL as the client_id.
      record = TestStore.peek(query["code"])
      assert record.data.client_id == client_id
    end

    # A server with no :client_jwks does not support request objects in
    # general, but a document client brings its own keys, so its signed
    # request is verified against them.
    defp cimd_signed_request(client_id) do
      signed_request_object(%{
        "iss" => client_id,
        "client_id" => client_id,
        "redirect_uri" => @cimd_redirect_uri,
        "state" => "from-object"
      })
    end

    test "a document client's signed request object is verified against the document's keys" do
      client_id = unique_cimd_client_id()
      {request, client_jwk} = cimd_signed_request(client_id)
      script_doc(client_id, cimd_doc(%{"jwks" => %{"keys" => [client_jwk]}}))
      put_config(client_id_metadata: cimd_config())

      conn = call(%{"client_id" => client_id, "response_type" => "code", "request" => request})

      assert conn.status == 302
      assert location(conn) =~ @cimd_redirect_uri
      query = location_query(conn)
      assert query["state"] == "from-object"
      assert TestStore.peek(query["code"]).data.client_id == client_id
    end

    test "a document client's request object signed by another key is invalid_request_object" do
      client_id = unique_cimd_client_id()
      {request, _signing_jwk} = cimd_signed_request(client_id)
      {_other_request, other_jwk} = cimd_signed_request(client_id)
      script_doc(client_id, cimd_doc(%{"jwks" => %{"keys" => [other_jwk]}}))
      put_config(client_id_metadata: cimd_config())

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => @cimd_redirect_uri,
            "request" => request
          })
        )

      assert %{"error" => "invalid_request_object"} = query = location_query(conn)
      refute Map.has_key?(query, "code")
    end

    test "on the same server a document client without keys, and a registered client, get request_not_supported" do
      client_id = unique_cimd_client_id()
      {request, _jwk} = cimd_signed_request(client_id)
      script_doc(client_id, cimd_doc())
      put_config(client_id_metadata: cimd_config())

      keyless =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => @cimd_redirect_uri,
            "request" => request
          })
        )

      assert %{"error" => "request_not_supported"} = location_query(keyless)

      {registered_request, _jwk} = signed_request_object(%{})
      registered = call(valid_params(%{"request" => registered_request}))
      assert %{"error" => "request_not_supported"} = location_query(registered)
    end

    test "rejects a redirect_uri not in the document (direct error)" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc())
      put_config(client_id_metadata: cimd_config())

      conn =
        call(
          valid_params(%{
            "client_id" => client_id,
            "redirect_uri" => "https://app.example/not-registered"
          })
        )

      # Non-redirectable: the supplied redirect_uri is not in the document, so a
      # direct error (never a redirect back to the untrusted URI).
      assert conn.status == 400
      refute get_resp_header(conn, "location") |> Enum.any?(&(&1 =~ "not-registered"))
    end

    test "rejects a non-same-origin redirect_uri when same-origin is enforced" do
      client_id = unique_cimd_client_id()
      # The document registers a redirect_uri on a DIFFERENT origin than the
      # client_id URL. Exact-match passes, but the same-origin tightening
      # (default on) rejects it.
      cross_origin = "https://other.example/cb"
      script_doc(client_id, cimd_doc(%{"redirect_uris" => [cross_origin]}))
      put_config(client_id_metadata: cimd_config(require_same_origin_redirect_uri: true))

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => cross_origin}))

      assert conn.status == 400
    end

    test "permits a non-same-origin redirect_uri when same-origin is disabled" do
      client_id = unique_cimd_client_id()
      cross_origin = "https://other.example/cb"
      script_doc(client_id, cimd_doc(%{"redirect_uris" => [cross_origin]}))
      put_config(client_id_metadata: cimd_config(require_same_origin_redirect_uri: false))

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => cross_origin}))

      assert conn.status == 302
      assert location(conn) =~ cross_origin
    end

    test "an unresolvable CIMD client_id is a non-redirectable error" do
      client_id = unique_cimd_client_id()
      StubFetcher.script(client_id, {:error, {:status, 404}})
      put_config(client_id_metadata: cimd_config())

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => @cimd_redirect_uri}))

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end

    test "an opaque client_id still flows through :load_client when CIMD is enabled" do
      put_config(client_id_metadata: cimd_config())

      # The opaque @client_id is not a URL, so CIMD never applies; the host
      # registry resolves it exactly as before.
      conn = call(valid_params())

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "a CIMD client_id is ignored (host registry) when the feature is disabled" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc())
      put_config(client_id_metadata: cimd_config(enabled: false))

      # With CIMD disabled the URL is treated as an opaque client_id; the host
      # registry has no such client, so it is a non-redirectable error.
      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => @cimd_redirect_uri}))

      assert conn.status == 400
    end

    test "transient CIMD fetch failure renders HTTP 503 directly without redirecting" do
      client_id = unique_cimd_client_id()
      StubFetcher.script(client_id, {:error, {:status, 503}})
      put_config(client_id_metadata: cimd_config())

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => @cimd_redirect_uri}))

      assert conn.status == 503
      assert get_resp_header(conn, "location") == []
      assert conn.resp_body =~ "temporarily_unavailable"
    end

    test "empty CIMD capability intersection with server config renders HTTP 400 directly" do
      client_id = unique_cimd_client_id()
      script_doc(client_id, cimd_doc(%{"grant_types" => ["urn:example:unsupported_grant"]}))
      put_config(client_id_metadata: cimd_config())

      conn =
        call(valid_params(%{"client_id" => client_id, "redirect_uri" => @cimd_redirect_uri}))

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end
  end

  describe "PAR-required policy" do
    test "rejects direct authorization requests when PAR is required" do
      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      conn = call(valid_params())

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      assert query["state"] == "xyz"
      refute Map.has_key?(query, "code")
    end

    test "accepts authorization requests resolved from a PAR request_uri" do
      request_uri = "urn:ietf:params:oauth:request_uri:test"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      query = location_query(conn)
      assert is_binary(query["code"])
      assert query["state"] == "xyz"
    end

    test "the host reads id_token_hint and login_hint from a request that arrived through PAR" do
      request_uri = "urn:ietf:params:oauth:request_uri:hints"
      test_pid = self()

      put_config(
        par_store: PARStore,
        authenticate_resource_owner: fn _conn, request, _auth_opts ->
          send(test_pid, {:request, request})
          {:authenticated, %{subject: "user-42"}}
        end
      )

      pushed = valid_params(%{"login_hint" => "alice@example.com", "id_token_hint" => "eyJ.hint.jwt"})
      :ok = PARStore.put(request_uri, pushed, 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert is_binary(location_query(conn)["code"])
      assert_received {:request, request}
      assert request.login_hint == "alice@example.com"
      assert request.id_token_hint == "eyJ.hint.jwt"
    end

    test "a raising private-context callback propagates after PAR claims the request_uri" do
      request_uri = "urn:ietf:params:oauth:request_uri:private-context-raise"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore,
        authorization_code_completion: &passthrough_completion/2,
        authorization_code_private_context: fn _context ->
          raise "injected private-context callback failure"
        end
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      assert_raise RuntimeError, "injected private-context callback failure", fn ->
        call(%{"client_id" => @client_id, "request_uri" => request_uri})
      end

      # The PAR reference is claimed before the private-context callback runs;
      # a raised host callback therefore cannot leave it available for retry.
      assert :error = PARStore.fetch(request_uri)
    end

    test "completion consumes the PAR request_uri (RFC 9126 single-use)" do
      request_uri = "urn:ietf:params:oauth:request_uri:single-use"

      put_config(require_pushed_authorization_requests: true, par_store: PARStore)
      :ok = PARStore.put(request_uri, valid_params(), 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
      # The reference was claimed atomically at completion, so the store no longer
      # holds it - a later presentation resolves nothing.
      assert :error = PARStore.fetch(request_uri)
    end

    test "a lost single-use claim at completion redirects invalid_request_uri and issues no code" do
      request_uri = "urn:ietf:params:oauth:request_uri:race-lost"

      # fetch resolves (the request is validated and consent runs) but the atomic
      # take loses - as if a concurrent completion consumed the reference first.
      put_config(require_pushed_authorization_requests: true, par_store: TakeLosesPARStore)
      :ok = TakeLosesPARStore.put(request_uri, valid_params(), 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      query = location_query(conn)
      refute Map.has_key?(query, "code")
      assert query["error"] == "invalid_request_uri"
    end

    test "an unexpected single-use claim result is a sanitized integration failure" do
      request_uri = "urn:ietf:params:oauth:request_uri:store-fault"

      put_config(require_pushed_authorization_requests: true, par_store: TakeFaultsPARStore)
      :ok = TakeFaultsPARStore.put(request_uri, valid_params(), 60)

      assert_raise RuntimeError, ~r/take\/1 violated its PAR-store return contract/, fn ->
        call(%{"client_id" => @client_id, "request_uri" => request_uri})
      end

      assert {:ok, _params} = TakeFaultsPARStore.fetch(request_uri)
    end

    test "ignores front-channel state outside a resolved PAR request" do
      request_uri = "urn:ietf:params:oauth:request_uri:state-outside-par"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params() |> Map.delete("state"), 60)

      conn =
        call(%{
          "client_id" => @client_id,
          "request_uri" => request_uri,
          "state" => "front-channel-state"
        })

      assert conn.status == 302
      query = location_query(conn)
      assert is_binary(query["code"])
      refute Map.has_key?(query, "state")
    end

    test "carries a PAR DPoP thumbprint into the issued authorization code" do
      request_uri = "urn:ietf:params:oauth:request_uri:dpop-bound"
      jkt = Attesto.Secret.hash("par-proof-key")

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, Map.put(valid_params(), "dpop_jkt", jkt), 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      code = location_query(conn)["code"]
      assert TestStore.peek(code).data.dpop_jkt == jkt
    end

    test "preserves a PAR-verified DPoP thumbprint when the pushed request used a signed request object" do
      # Regression guard: PAR stores the proof-verified thumbprint at the TOP
      # LEVEL of the pushed params AND retains the signed `request` JWT. validate/2
      # re-merges the request object (replacing the param map with the object's),
      # so the top-level dpop_jkt is dropped from `request.dpop_jkt` - the
      # controller must read the PAR-verified value directly or the code is minted
      # UNBOUND (the DPoP sender-constraint silently lost).
      request_uri = "urn:ietf:params:oauth:request_uri:par-jar-dpop"
      jkt = Attesto.Secret.hash("par-jar-proof-key")

      request_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {_kty, pub} = JOSE.JWK.to_public_map(request_key)
      client_jwk = Map.merge(pub, %{"kid" => "rk", "alg" => "ES256"})

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore,
        client_jwks: fn _client -> %{"keys" => [client_jwk]} end
      )

      now = System.system_time(:second)

      claims = %{
        "iss" => @client_id,
        "aud" => "https://issuer.example.com",
        "client_id" => @client_id,
        "redirect_uri" => @redirect_uri,
        "response_type" => "code",
        "scope" => "openid",
        "code_challenge" => @code_challenge,
        "code_challenge_method" => "S256",
        "nbf" => now,
        "exp" => now + 300
      }

      header = %{"alg" => "ES256", "kid" => "rk", "typ" => "oauth-authz-req+jwt"}
      {_header, request} = request_key |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()

      # Exactly what par.ex stores: object params re-tagged with "request", plus
      # the proof-verified thumbprint at the top level.
      stored = %{"client_id" => @client_id, "request" => request, "dpop_jkt" => jkt}
      :ok = PARStore.put(request_uri, stored, 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      code = location_query(conn)["code"]
      assert TestStore.peek(code).data.dpop_jkt == jkt
    end

    test "uses the bound client and ignores other front-channel params when the client_id matches" do
      request_uri = "urn:ietf:params:oauth:request_uri:bound-client-mismatch"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      conn = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert conn.status == 302
      code = location_query(conn)["code"]
      assert is_binary(code)
      assert TestStore.peek(code).data.client_id == @client_id
    end

    test "rejects a front-channel client_id that does not match the request_uri's bound client" do
      # RFC 9126 §2.2 / FAPI2SPFinalPAREnsureRequestUriIsBoundToClient: the
      # request_uri is bound to the client that pushed it; a different client
      # replaying the reference (mismatched front-channel client_id) is rejected,
      # non-redirectable (the bound redirect_uri is not trusted for this caller).
      request_uri = "urn:ietf:params:oauth:request_uri:bound-client"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      conn = call(%{"client_id" => "front-channel-client", "request_uri" => request_uri})

      # Non-redirectable direct error: a 400 means no authorization code was issued.
      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
    end

    test "a PAR request_uri survives re-entry until a code is issued" do
      # FAPI2 / RFC 9126 PAREnsureServerAcceptsReusedRequestUriBeforeAuthenticationCompletion:
      # a login that halts (host redirects to its own login page) issues no code,
      # so the request_uri MUST remain usable for the host's re-entry.
      request_uri = "urn:ietf:params:oauth:request_uri:reentry"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore,
        authenticate_resource_owner: fn conn, _request, _opts ->
          {:halt, Plug.Conn.send_resp(conn, 200, "login")}
        end
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      first = call(%{"client_id" => @client_id, "request_uri" => request_uri})
      second = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      # Both halt at the host login (no code, no error); the reference is untouched.
      assert first.status == 200
      assert second.status == 200
      assert {:ok, _} = PARStore.fetch(request_uri)
    end

    test "a completed PAR flow consumes the request_uri (single-use, RFC 9126 §2.2)" do
      # FAPI2 / RFC 9126 PARAttemptReuseRequestUri: once a code is issued the
      # request_uri is consumed, so replaying it within the TTL is rejected as
      # invalid_request_uri rather than minting a second code.
      request_uri = "urn:ietf:params:oauth:request_uri:single-use"

      put_config(
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      first = call(%{"client_id" => @client_id, "request_uri" => request_uri})
      second = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      assert first.status == 302
      assert is_binary(location_query(first)["code"])

      assert second.status == 400
      assert JSON.decode!(second.resp_body)["error"] == "invalid_request_uri"
      assert :error = PARStore.fetch(request_uri)
    end

    test "an unknown/expired PAR request_uri is a direct invalid_request_uri" do
      # RFC 9126 §2.2 / FAPI2SPFinalPARAttemptToUseExpiredRequestUri: a PAR
      # `urn:ietf:params:oauth:request_uri:` reference that is not in the store
      # (expired or never issued) must be rejected as invalid_request_uri, never
      # treated as an absent reference (which would surface the wrong error).
      put_config(require_pushed_authorization_requests: true, par_store: PARStore)

      conn =
        call(%{
          "client_id" => @client_id,
          "request_uri" => "urn:ietf:params:oauth:request_uri:does-not-exist"
        })

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request_uri"
    end

    test "an unknown/expired PAR request_uri renders the invalid_request_uri code in the HTML error page" do
      # A browser (Accept: text/html) hitting an expired request_uri must see the
      # SAME error code as the JSON body. The HTML page previously hardcoded
      # `invalid_request`, which the FAPI2 par-attempt-to-use-expired-request_uri
      # conformance test (reading the rendered page) rejects.
      put_config(require_pushed_authorization_requests: true, par_store: PARStore)

      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("accept", "text/html")
        |> AuthorizeController.authorize(%{
          "client_id" => @client_id,
          "request_uri" => "urn:ietf:params:oauth:request_uri:does-not-exist"
        })

      assert conn.status == 400
      assert get_resp_header(conn, "content-type") == ["text/html; charset=utf-8"]
      assert conn.resp_body =~ "<code>invalid_request_uri</code>"
      refute conn.resp_body =~ "<code>invalid_request</code>"
    end
  end

  # ── Direct (non-redirectable) errors (OIDC Core §3.1.2.6) ─────────────────

  describe "direct errors (never a redirect)" do
    test "unknown client_id renders a direct 400, not a redirect" do
      conn = call(valid_params(%{"client_id" => "ghost"}))

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
      assert %{"error" => "invalid_request"} = json_response(conn, 400)
    end

    test "an unexpected client-store result is a sanitized integration failure" do
      put_config(load_client: fn _client_id -> {:error, :store_unavailable} end)

      assert_raise RuntimeError, ":load_client callback violated its return contract", fn ->
        call(valid_params())
      end
    end

    test "missing client_id renders a direct 400" do
      conn = valid_params(%{}) |> Map.delete("client_id") |> call()

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end

    test "unregistered redirect_uri renders a direct 400, not a redirect" do
      conn = call(valid_params(%{"redirect_uri" => "https://evil.example.com/cb"}))

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end

    test "unregistered redirect_uri renders an HTML error page for browser requests" do
      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("accept", "text/html")
        |> AuthorizeController.authorize(valid_params(%{"redirect_uri" => "https://evil.example.com/cb"}))

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
      assert get_resp_header(conn, "content-type") == ["text/html; charset=utf-8"]
      assert conn.resp_body =~ "Authorization request error"
      assert conn.resp_body =~ "redirect_uri is not registered for this client"
    end

    test "an explicit text/html q=0 preference keeps direct errors in JSON" do
      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("accept", "text/html;q=0, application/json")
        |> AuthorizeController.authorize(valid_params(%{"redirect_uri" => "https://evil.example.com/cb"}))

      assert conn.status == 400
      assert get_resp_header(conn, "content-type") == ["application/json; charset=utf-8"]
      assert %{"error" => "invalid_request"} = JSON.decode!(conn.resp_body)
    end

    test "missing redirect_uri renders a direct 400" do
      conn = valid_params(%{}) |> Map.delete("redirect_uri") |> call()

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end

    test "insecure transport renders a direct 400 when HTTPS is required" do
      conn =
        build_conn()
        |> Map.put(:scheme, :http)
        |> with_config()
        |> AuthorizeController.authorize(valid_params())

      assert conn.status == 400
      assert get_resp_header(conn, "location") == []
    end
  end

  # ── Redirectable errors (RFC 6749 §4.1.2.1) ───────────────────────────────

  describe "redirectable errors (back to the validated redirect_uri)" do
    test "bad response_type redirects with unsupported_response_type + state" do
      conn = call(valid_params(%{"response_type" => "token"}))

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "unsupported_response_type"
      assert query["state"] == "xyz"
      assert location(conn) =~ @redirect_uri
    end

    test "missing PKCE challenge redirects with invalid_request" do
      conn = valid_params(%{}) |> Map.delete("code_challenge") |> call()

      assert conn.status == 302
      assert location_query(conn)["error"] == "invalid_request"
    end

    test "a request object failing the FAPI Message Signing policy is rejected at /authorize" do
      # Guards that the controller threads :request_object_policy into
      # AuthorizationRequest.validate/2: under the FAPI profile this object
      # (no nbf) must be rejected; the default generic policy would accept it.
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})
      {_kty, pub} = JOSE.JWK.to_public_map(request_key)
      client_jwk = Map.merge(pub, %{"kid" => "rk", "alg" => "ES256"})

      put_config(
        client_jwks: fn _client -> %{"keys" => [client_jwk]} end,
        request_object_policy: Policy.fapi_message_signing()
      )

      claims = %{
        "iss" => @client_id,
        "aud" => "https://issuer.example.com",
        "client_id" => @client_id,
        "redirect_uri" => @redirect_uri,
        "response_type" => "code",
        "scope" => "openid",
        "code_challenge" => @code_challenge,
        "code_challenge_method" => "S256"
      }

      header = %{"alg" => "ES256", "kid" => "rk", "typ" => "oauth-authz-req+jwt"}
      {_header, request} = request_key |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()

      conn =
        call(%{"client_id" => @client_id, "redirect_uri" => @redirect_uri, "request" => request})

      assert conn.status == 302
      assert location_query(conn)["error"] == "invalid_request_object"
    end

    test "includes RFC 9207 iss in query, form_post, and JARM authorization error responses by default" do
      query_conn = valid_params(%{}) |> Map.delete("code_challenge") |> call()
      assert query_conn.status == 302
      query = location_query(query_conn)
      assert query["error"] == "invalid_request"
      assert query["iss"] == "https://issuer.example.com"

      form_conn = valid_params(%{"response_mode" => "form_post"}) |> Map.delete("code_challenge") |> call()
      assert form_conn.status == 200
      assert form_conn.resp_body =~ ~s(name="error" value="invalid_request")
      assert form_conn.resp_body =~ ~s(name="iss" value="https://issuer.example.com")

      jarm_conn = valid_params(%{"response_mode" => "query.jwt"}) |> Map.delete("code_challenge") |> call()
      assert jarm_conn.status == 302
      claims = decode_jarm(location_query(jarm_conn)["response"])
      assert claims["error"] == "invalid_request"
      assert claims["iss"] == "https://issuer.example.com"
    end

    test "PKCE plain method redirects with invalid_request (no downgrade)" do
      conn = call(valid_params(%{"code_challenge_method" => "plain"}))

      assert conn.status == 302
      assert location_query(conn)["error"] == "invalid_request"
    end

    test "invalid scope token redirects with invalid_scope" do
      conn = call(valid_params(%{"scope" => "openid \"bad\""}))

      assert conn.status == 302
      assert location_query(conn)["error"] == "invalid_scope"
    end

    test "unsupported request_uri redirects with request_uri_not_supported when no PAR store is configured" do
      conn = call(valid_params(%{"request_uri" => "https://client.example.com/request.jwt"}))

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "request_uri_not_supported"
      assert query["state"] == "xyz"
      refute Map.has_key?(query, "code")
    end

    test "no code is issued when a redirectable error fires" do
      conn = call(valid_params(%{"response_type" => "token"}))

      refute Map.has_key?(location_query(conn), "code")
    end
  end

  # ── Login / consent host hooks ────────────────────────────────────────────

  describe "host login/consent hooks" do
    test "an unauthenticated owner has the connection handed to the host (no code)" do
      put_config(
        authenticate_resource_owner: fn conn, _request, _opts ->
          {:halt, conn |> Plug.Conn.put_resp_header("location", "/login") |> Plug.Conn.send_resp(302, "")}
        end
      )

      conn = call(valid_params())

      # Host redirected to its own login page; no authorization code issued.
      assert location(conn) == "/login"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "denied consent redirects with access_denied" do
      put_config(consent: fn _conn, _request, _subject -> {:denied, :user_refused} end)

      conn = call(valid_params())

      assert conn.status == 302
      assert location_query(conn)["error"] == "access_denied"
      assert location_query(conn)["state"] == "xyz"
    end

    test "consent halting hands the connection to the host (no code)" do
      put_config(
        consent: fn conn, _request, _subject ->
          {:halt,
           conn
           |> Plug.Conn.put_resp_header("location", "/consent")
           |> Plug.Conn.send_resp(302, "")}
        end
      )

      conn = call(valid_params())

      assert location(conn) == "/consent"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "missing authenticate_resource_owner callback fails closed with server_error" do
      put_config(authenticate_resource_owner: nil)

      conn = call(valid_params())

      assert conn.status == 302
      assert location_query(conn)["error"] == "server_error"
    end

    test "absent consent callback implicitly grants only for an explicitly confidential client" do
      put_config(consent: nil, client_public?: fn _client -> false end)

      conn = call(valid_params())

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "prompt=consent without a consent callback is consent_required for a confidential client" do
      put_config(consent: nil, client_public?: fn _client -> false end)

      conn = call(valid_params(%{"prompt" => "consent"}))

      assert conn.status == 302
      assert location_query(conn)["error"] == "consent_required"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "prompt=consent runs the consent callback when one is configured" do
      test_pid = self()

      put_config(
        client_public?: fn _client -> false end,
        consent: fn _conn, request, subject ->
          send(test_pid, {:consent_prompt, request.prompt})
          {:consented, subject}
        end
      )

      conn = call(valid_params(%{"prompt" => "consent"}))

      assert_received {:consent_prompt, ["consent"]}
      assert is_binary(location_query(conn)["code"])
    end

    test "a public client cannot receive implicit consent when the callback is absent" do
      put_config(consent: nil, client_public?: fn _client -> true end)

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            conn = call(valid_params())

            assert conn.status == 302
            assert location_query(conn)["error"] == "server_error"
            refute Map.has_key?(location_query(conn), "code")
          end
        )

      assert log =~ "public-client authorization requires an explicit :consent callback"
    end

    test "prompt=none reports consent_required for a public client without a consent callback" do
      put_config(consent: nil, client_public?: fn _client -> true end)

      conn = call(valid_params(%{"prompt" => "none"}))

      assert conn.status == 302
      assert location_query(conn)["error"] == "consent_required"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "an explicit approval still authorizes a public client" do
      put_config(
        client_public?: fn _client -> true end,
        consent: fn _conn, _request, subject -> {:consented, subject} end
      )

      conn = call(valid_params())

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "an invalid authenticate_resource_owner result is logged without callback data" do
      put_config(
        authenticate_resource_owner: fn _conn, _request, _opts ->
          {:invalid_callback_result, %{private_value: "authorize-login-private-sentinel"}}
        end
      )

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            conn = call(valid_params())

            assert conn.status == 302
            assert location_query(conn)["error"] == "server_error"
          end
        )

      assert log =~ "authenticate_resource_owner callback returned an invalid result"
      refute log =~ "authorize-login-private-sentinel"
    end

    test "an invalid consent result is logged without callback data" do
      put_config(
        consent: fn _conn, _request, _subject ->
          {:invalid_callback_result, %{private_value: "authorize-consent-private-sentinel"}}
        end
      )

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            conn = call(valid_params())

            assert conn.status == 302
            assert location_query(conn)["error"] == "server_error"
          end
        )

      assert log =~ "consent callback returned an invalid result"
      refute log =~ "authorize-consent-private-sentinel"
    end

    test "a host failure from either callback is that RFC 6749 §4.1.2.1 code by redirect" do
      for reason <- [:server_error, :temporarily_unavailable], prompt <- [%{}, %{"prompt" => "none"}] do
        put_config(
          authenticate_resource_owner: fn _conn, _request, _opts -> {:error, reason} end,
          consent: fn _conn, _request, subject -> {:consented, subject} end
        )

        log =
          capture_log(
            [
              format: "$message $metadata\n",
              metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
            ],
            fn -> assert_host_failure(call(valid_params(prompt)), reason) end
          )

        refute log =~ "returned an invalid result"

        put_config(
          authenticate_resource_owner: fn _conn, _request, _opts -> {:authenticated, %{subject: "user-42"}} end,
          consent: fn _conn, _request, _subject -> {:error, reason} end
        )

        log =
          capture_log(
            [
              format: "$message $metadata\n",
              metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
            ],
            fn -> assert_host_failure(call(valid_params(prompt)), reason) end
          )

        refute log =~ "returned an invalid result"
      end
    end

    test "a callback may answer temporarily_unavailable when parking fails" do
      put_config(
        par_store: __MODULE__.UnavailableParkStore,
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authenticate_resource_owner: fn conn, request, _opts ->
          case Interaction.park(conn, request) do
            {:ok, _resume_id} -> flunk("the store refused the request")
            {:error, :unavailable} -> {:error, :temporarily_unavailable}
          end
        end
      )

      conn =
        :get
        |> Plug.Test.conn("/oauth/authorize?" <> URI.encode_query(valid_params()))
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-1")
        |> with_config()
        |> AuthorizeController.authorize(valid_params())

      assert_host_failure(conn, :temporarily_unavailable)
    end

    defp assert_host_failure(conn, reason) do
      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == Atom.to_string(reason)
      refute Map.has_key?(query, "code")
      refute Map.has_key?(query, "error_description")
    end
  end

  # ── nonce policy (OIDC Core §3.1.2.1) ──────────────────────────────────────

  describe "require_nonce policy" do
    test "an OIDC request without a nonce is rejected when require_nonce is set" do
      put_config(require_nonce: true)

      conn = valid_params(%{}) |> Map.delete("nonce") |> call()

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      assert query["state"] == "xyz"
      # The error is redirectable (the redirect_uri is trusted), never a code.
      refute Map.has_key?(query, "code")
    end

    test "an OIDC request with a nonce still succeeds when require_nonce is set" do
      put_config(require_nonce: true)

      conn = call(valid_params())

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "a non-OIDC request without a nonce is unaffected by require_nonce" do
      # No `openid` scope => not an OpenID Connect Authentication Request, so the
      # nonce requirement does not apply (RFC 6749 keeps the code at SHOULD).
      put_config(require_nonce: true)

      conn = valid_params(%{"scope" => "profile"}) |> Map.delete("nonce") |> call()

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "an OIDC request without a nonce succeeds when require_nonce is unset (default)" do
      conn = valid_params(%{}) |> Map.delete("nonce") |> call()

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "require_nonce follows effective granted scope after :authorize_scope narrows openid away" do
      put_config(
        require_nonce: true,
        authorize_scope: fn _client, _requested -> {:ok, ["profile"]} end
      )

      conn = valid_params(%{"scope" => "openid profile"}) |> Map.delete("nonce") |> call()

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "require_nonce rejects missing nonce when :authorize_scope retains openid" do
      put_config(
        require_nonce: true,
        authorize_scope: fn _client, _requested -> {:ok, ["openid"]} end
      )

      conn = valid_params(%{"scope" => "openid profile"}) |> Map.delete("nonce") |> call()

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      refute Map.has_key?(query, "code")
    end
  end

  describe "storable nonce and response parameter stripping" do
    test "nonce containing a NUL byte is rejected with a redirect error before code issuance" do
      conn = valid_params(%{"nonce" => "bad\x00nonce"}) |> call()

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      assert query["state"] == "xyz"
      refute Map.has_key?(query, "code")
    end

    test "form_post and fragment.jwt strip registered state and code from redirect_uri while keeping other params" do
      query_redirect = "https://client.example.com/callback?keep=1&state=static&code=old"

      put_config(client_redirect_uris: fn _client -> [query_redirect] end)

      form_conn = call(valid_params(%{"redirect_uri" => query_redirect, "response_mode" => "form_post"}))
      assert form_conn.status == 200
      assert form_conn.resp_body =~ ~s(<form method="post" action="https://client.example.com/callback?keep=1">)
      refute form_conn.resp_body =~ "state=static"
      refute form_conn.resp_body =~ "code=old"

      frag_conn = call(valid_params(%{"redirect_uri" => query_redirect, "response_mode" => "fragment.jwt"}))
      assert frag_conn.status == 302
      [base, fragment] = frag_conn |> location() |> String.split("#", parts: 2)
      assert base == "https://client.example.com/callback?keep=1"
      assert fragment =~ "response="
    end
  end

  describe "router path parameters under Interaction resume" do
    test "resuming under scope \"/:tenant\" ignores router path params and still rejects extra query params" do
      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1
      )

      initial_conn =
        Plug.Test.conn(:get, "/acme/oauth/authorize", valid_params())
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-tenant")
        |> with_config()
        |> TenantRouter.call(TenantRouter.init([]))

      assert initial_conn.status == 200
      assert_receive {:parked, resume_id}

      resumed_conn =
        Plug.Test.conn(:get, "/acme/oauth/authorize", %{"resume" => resume_id})
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-tenant")
        |> with_config()
        |> TenantRouter.call(TenantRouter.init([]))

      assert resumed_conn.status == 302
      assert is_binary(location_query(resumed_conn)["code"])

      # A tampered query parameter beside `resume` is still refused even under dynamic scope.
      {:ok, parked_id} =
        Plug.Test.conn(:get, "/acme/oauth/authorize", valid_params())
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-tenant")
        |> with_config()
        |> then(fn c ->
          c = TenantRouter.call(c, TenantRouter.init([]))
          assert c.status == 200
          receive do: ({:parked, id} -> {:ok, id})
        end)

      tampered_conn =
        Plug.Test.conn(:get, "/acme/oauth/authorize", %{"resume" => parked_id, "scope" => "admin"})
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-tenant")
        |> with_config()
        |> TenantRouter.call(TenantRouter.init([]))

      assert tampered_conn.status == 400
    end
  end

  # ── prompt handling (OIDC Core §3.1.2.1 / §3.1.2.6) ────────────────────────

  describe "response_mode=form_post (OAuth 2.0 Form Post Response Mode)" do
    defp form_fields(conn) do
      ~r/<input type="hidden" name="([^"]*)" value="([^"]*)"\/>/
      |> Regex.scan(conn.resp_body)
      |> Map.new(fn [_, name, value] -> {name, value} end)
    end

    test "a successful response is an auto-submitting form POST with no data in a URL" do
      conn = call(valid_params(%{"response_mode" => "form_post"}))

      assert conn.status == 200
      assert get_resp_header(conn, "location") == []
      assert get_resp_header(conn, "content-type") == ["text/html; charset=utf-8"]
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert [csp] = get_resp_header(conn, "content-security-policy")
      assert csp =~ "form-action https: http:"

      assert conn.resp_body =~ ~s(<form method="post" action="https://client.example.com/callback">)
      assert conn.resp_body =~ ~s|onload="document.forms[0].submit()"|

      fields = form_fields(conn)
      assert %{"code" => code, "state" => "xyz", "iss" => "https://issuer.example.com"} = fields
      assert %{data: %{client_id: @client_id}} = TestStore.peek(code)
      refute Map.has_key?(fields, "response")
    end

    test "values are HTML-escaped" do
      state = ~s(a"b<c>&d')
      conn = call(valid_params(%{"response_mode" => "form_post", "state" => state}))

      refute conn.resp_body =~ state
      assert conn.resp_body =~ ~s(name="state" value="a&quot;b&lt;c&gt;&amp;d&#39;")
    end

    test "a redirectable error is delivered the same way" do
      put_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)

      conn = call(valid_params(%{"response_mode" => "form_post"}))

      assert conn.status == 200
      assert get_resp_header(conn, "location") == []
      assert %{"error" => "invalid_scope", "state" => "xyz"} = fields = form_fields(conn)
      refute Map.has_key?(fields, "code")
    end

    test "a validation error on a form_post request is delivered the same way" do
      conn = call(valid_params(%{"response_mode" => "form_post", "scope" => ~s(open"id)}))

      assert conn.status == 200
      assert %{"error" => "invalid_scope"} = form_fields(conn)
    end

    test "a deployment that does not list form_post refuses it by redirect" do
      put_config(response_modes_supported: ["query"])

      conn = call(valid_params(%{"response_mode" => "form_post"}))
      assert %{"error" => "invalid_request"} = location_query(conn)
    end
  end

  describe ":authorization_code_issuance" do
    import ExUnit.CaptureLog

    test "the host runs issuance through the continuation and sees a secret-free context" do
      test_pid = self()

      put_config(
        authorization_code_completion: &passthrough_completion/2,
        authorization_code_private_context: fn _context -> %{"security_epoch" => 42} end,
        authorization_code_issuance: fn context, continuation ->
          send(test_pid, {:issuance_context, context})
          result = continuation.()
          send(test_pid, {:issuance_result, result})
          result
        end
      )

      conn = call(valid_params())
      code = location_query(conn)["code"]
      record = TestStore.peek(code)

      assert_receive {:issuance_context, context}
      assert_receive {:issuance_result, {:ok, ^code}}

      assert context == %{
               client_id: @client_id,
               subject: "user-42",
               family_id: record.data.family_id,
               private_context: %{"security_epoch" => 42}
             }
    end

    test "without a private-context callback the context carries nil for it" do
      test_pid = self()

      put_config(
        authorization_code_issuance: fn context, continuation ->
          send(test_pid, {:issuance_context, context})
          continuation.()
        end
      )

      assert is_binary(location_query(call(valid_params()))["code"])
      assert_receive {:issuance_context, %{private_context: nil, subject: "user-42"}}
    end

    test "the Repo.transaction/1 wrapper around a committed result is accepted" do
      put_config(authorization_code_issuance: fn _context, continuation -> {:ok, continuation.()} end)

      assert is_binary(location_query(call(valid_params()))["code"])
    end

    test "a host refusal becomes the redirectable error it names and no code is stored" do
      for {error, expected} <- [
            {:access_denied, "access_denied"},
            {:server_error, "server_error"},
            {:temporarily_unavailable, "temporarily_unavailable"}
          ] do
        TestStore.reset()

        put_config(
          authorization_code_issuance: fn _context, _continuation ->
            {:error, AttestoPhoenix.OAuthError.new(error, "host detail that must not reach the client")}
          end
        )

        query = location_query(call(valid_params()))

        assert %{"error" => ^expected, "state" => "xyz"} = query
        refute Map.has_key?(query, "code")
        refute Map.has_key?(query, "error_description")
        assert TestStore.count() == 0
      end
    end

    test "login_required is honored for prompt=none and is a server_error otherwise" do
      put_config(
        authorization_code_issuance: fn _context, _continuation ->
          {:error, AttestoPhoenix.OAuthError.new(:login_required)}
        end
      )

      assert %{"error" => "login_required"} = location_query(call(valid_params(%{"prompt" => "none"})))

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            assert %{"error" => "server_error"} = location_query(call(valid_params()))
          end
        )

      assert log =~ "refused with an inapplicable error"
    end

    test "a success returned without calling the continuation issues nothing" do
      put_config(authorization_code_issuance: fn _context, _continuation -> {:ok, "forged-code"} end)

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            query = location_query(call(valid_params()))
            assert %{"error" => "server_error"} = query
            refute Map.has_key?(query, "code")
          end
        )

      assert log =~ "callback returned without invoking the continuation"
      assert log =~ "callback=authorization code issuance callback"
      assert TestStore.count() == 0
    end

    test "the continuation runs at most once" do
      test_pid = self()

      put_config(
        authorization_code_issuance: fn _context, continuation ->
          first = continuation.()
          send(test_pid, {:second, continuation.()})
          first
        end
      )

      log =
        capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            assert is_binary(location_query(call(valid_params()))["code"])
          end
        )

      assert_receive {:second, {:error, :issuance_callback_contract_violation}}
      assert log =~ "continuation was invoked more than once"
      assert log =~ "continuation=authorization code issuance continuation"
      assert TestStore.count() == 1
    end
  end

  describe "park and resume (AttestoPhoenix.Interaction)" do
    defp decision_config(overrides \\ []) do
      put_config(
        Keyword.merge(
          [interaction_browser_binding: &__MODULE__.browser_binding/1, consent: &consent_with_decision/3],
          overrides
        )
      )
    end

    defp consent_with_decision(conn, request, subject) do
      decision = Interaction.consent_decision(conn, request, subject)
      send(self(), {:consent_decision, decision})
      send(self(), {:consent_request, request})

      case decision do
        :allow ->
          {:consented, subject}

        :deny ->
          {:denied, :user_denied}

        nil ->
          {:ok, id} = Interaction.park(conn, request, subject: subject.subject)
          send(self(), {:consent_parked, id})
          {:halt, send_resp(conn, 200, "consent")}
      end
    end

    defp decision_conn(browser \\ "browser-1") do
      :post
      |> Plug.Test.conn("/consent")
      |> put_req_header("origin", "https://issuer.example.com")
      |> put_req_header("x-browser", browser)
      |> with_config()
    end

    defp park_for_decision(params \\ %{}) do
      assert call_query(valid_params(params)).resp_body == "consent"
      assert_received {:consent_decision, nil}
      assert_received {:consent_parked, id}
      id
    end

    for {store, ecto?} <- [{PARStore, false}, {EctoPARStore, true}] do
      if ecto?, do: @tag(:ecto)

      test "consent view reloads after login and preserves the decision with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)

        decision_config(
          par_store: store,
          repo: TestRepo,
          authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
          authorize_scope: fn _client, _scope -> {:ok, ~w(openid profile email)} end
        )

        assert call_query(Map.delete(valid_params(%{"prompt" => "login"}), "scope")).resp_body == "login"
        assert_received {:parked, login_id}
        assert call_query(%{"resume" => login_id}).resp_body == "consent"
        assert_received {:consent_parked, id}
        assert_received {:consent_request, consent_request}
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        refute token =~ id
        assert {:ok, pending} = Interaction.pending(conn, token)
        assert pending.request == consent_request
        assert pending.resume_id == id
        assert pending.subject == "user-42"
        assert pending.request.scope == ~w(openid profile email)
        assert pending.request.prompt == ["login"]
        assert {:ok, ^pending} = Interaction.pending(conn, token)
        other = put_req_header(conn, "x-browser", "browser-2")
        assert {:error, :invalid_resume} = Interaction.pending(other, token)
        assert :ok = Interaction.decide(conn, id, :allow, "user-42")
        assert {:ok, %{consent_decision: "allow", request: request}} = Interaction.pending(conn, token)
        assert request == pending.request
        assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
        assert_received {:consent_decision, :allow}
        assert {:error, :invalid_resume} = Interaction.pending(conn, token)
        assert {:error, :invalid_resume} = Interaction.decide(conn, id, :deny, "user-42")
      end

      if ecto?, do: @tag(:ecto)

      test "consent view rejects invalid handles, expiry and rebuild failures with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        salt = "attesto_phoenix.interaction.view"

        expired = Plug.Crypto.encrypt(conn.secret_key_base, salt, id, signed_at: System.system_time(:second) - 601)
        invalid = Plug.Crypto.encrypt(conn.secret_key_base, salt, %{"resume" => id})

        for bad <- [token <> "!", expired, invalid, nil, 42] do
          assert {:error, :invalid_resume} = Interaction.pending(conn, bad)
        end

        config = Config.resolve!(conn)
        bad_config = %{config | authorize_scope: fn _, _ -> {:error, :invalid_scope} end}
        bad_conn = put_private(conn, :attesto_phoenix_config, bad_config)
        assert {:error, :invalid_resume} = Interaction.pending(bad_conn, token)
        assert {:ok, %{resume_id: ^id}} = Interaction.pending(conn, token)
        assert {:ok, %{consent_decision: nil}} = Interaction.take(config, conn, id)
        assert {:error, :invalid_resume} = Interaction.pending(conn, token)

        expired_id = park_for_decision()
        expired_token = Interaction.view_token(conn, expired_id)
        key = Interaction.parked_key(expired_id, "browser-1")

        Config.with_request_config(config, fn ->
          assert {:ok, entry} = store.take(key)
          assert :ok = store.put(key, entry, 1)
        end)

        Process.sleep(1_100)
        assert {:error, :invalid_resume} = Interaction.pending(conn, expired_token)
      end
    end

    for {store, ecto?} <- [{PARStore, false}, {EctoPARStore, true}] do
      if ecto?, do: @tag(:ecto)

      test "consent view with subject: returns only that subject's request with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)

        assert {:ok, %{resume_id: ^id, subject: "user-42"} = pending} =
                 Interaction.pending(conn, token, subject: "user-42")

        assert {:ok, ^pending} = Interaction.pending(conn, token)
        assert {:ok, ^pending} = Interaction.pending(conn, token, [])

        for other <- ["user-43", "user-4", "user-422", "", nil, :"user-42", ~c"user-42", 42, ["user-42"]] do
          assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: other)
        end

        other_browser = put_req_header(conn, "x-browser", "browser-2")
        assert {:error, :invalid_resume} = Interaction.pending(other_browser, token, subject: "user-42")

        assert {:ok, ^pending} = Interaction.pending(conn, token, subject: "user-42")
        assert :ok = Interaction.decide(conn, id, :allow, "user-42")
        assert {:ok, %{consent_decision: "allow"}} = Interaction.pending(conn, token, subject: "user-42")
        assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: "user-43")
        assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
        assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: "user-42")
      end

      if ecto?, do: @tag(:ecto)

      test "consent view with subject: refuses an entry parked without a subject with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)

        decision_config(
          par_store: store,
          repo: TestRepo,
          authenticate_resource_owner: &__MODULE__.park_or_authenticate/3
        )

        assert call_query(valid_params(%{"prompt" => "login"})).resp_body == "login"
        assert_received {:parked, login_id}
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, login_id)

        assert {:ok, %{resume_id: ^login_id, subject: nil}} = Interaction.pending(conn, token)
        assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: "user-42")
        assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: nil)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(login_id, "browser-1")

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)
          subject = fn _client_id -> "user-42" end
          assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: subject)
          assert {:error, :invalid_resume} = Interaction.decide(conn, login_id, :allow, subject)
          assert {:ok, ^original} = store.fetch(key)
        end)

        assert {:ok, %{subject: nil}} = Interaction.pending(conn, token)
      end
    end

    for {store, ecto?} <- [{PARStore, false}, {EctoPARStore, true}] do
      if ecto?, do: @tag(:ecto)

      test "subject functions receive the parked client id for pending and decide with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")

        subject = fn client_id ->
          send(self(), {:subject_client, client_id})
          "user-42"
        end

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)
          assert {:ok, %{resume_id: ^id, subject: "user-42"}} = Interaction.pending(conn, token, subject: subject)
          assert_received {:subject_client, @client_id}
          refute_received {:subject_client, _}
          assert {:ok, ^original} = store.fetch(key)

          assert :ok = Interaction.decide(conn, id, :allow, subject)
          assert_received {:subject_client, @client_id}
          refute_received {:subject_client, _}
          expected = Map.put(original, "consent_decision", "allow")
          assert {:ok, ^expected} = store.fetch(key)
        end)

        assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
        assert_received {:consent_decision, :allow}
      end

      if ecto?, do: @tag(:ecto)

      test "invalid subject function results preserve pending and decided entries with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")

        Config.with_request_config(config, fn ->
          for decision <- [nil, :deny] do
            if decision do
              assert :ok = Interaction.decide(conn, id, decision, "user-42")
            end

            assert {:ok, original} = store.fetch(key)

            for value <- [nil, "", 42, "user-43", fn _ -> flunk("returned function was called") end] do
              subject = fn client_id ->
                send(self(), {:subject_client, client_id})
                value
              end

              assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: subject)
              assert_received {:subject_client, @client_id}
              assert {:ok, ^original} = store.fetch(key)
              assert {:error, :invalid_resume} = Interaction.decide(conn, id, :allow, subject)
              assert_received {:subject_client, @client_id}
              refute_received {:subject_client, _}
              assert {:ok, ^original} = store.fetch(key)
            end
          end
        end)
      end

      if ecto?, do: @tag(:ecto)

      test "subject functions are not called for unknown, expired or wrong-browser entries with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")
        subject = fn _ -> flunk("subject function was called for an unavailable entry") end
        unknown_id = String.duplicate("A", 43)
        unknown_token = Interaction.view_token(conn, unknown_id)

        assert {:error, :invalid_resume} = Interaction.pending(conn, unknown_token, subject: subject)
        assert {:error, :invalid_resume} = Interaction.decide(conn, unknown_id, :allow, subject)
        other_browser = put_req_header(conn, "x-browser", "browser-2")
        assert {:error, :invalid_resume} = Interaction.pending(other_browser, token, subject: subject)
        assert {:error, :invalid_resume} = Interaction.decide(other_browser, id, :allow, subject)

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)
          assert {:ok, ^original} = store.take(key)
          assert :ok = store.put(key, original, 1)
        end)

        Process.sleep(1_100)
        assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: subject)
        assert {:error, :invalid_resume} = Interaction.decide(conn, id, :allow, subject)
      end

      if ecto?, do: @tag(:ecto)

      test "subject functions are not called beyond the interaction lifetime with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")
        subject = fn _ -> flunk("subject function was called beyond the interaction lifetime") end

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)
          expired = Map.put(original, "parked_at", System.system_time(:second) - config.interaction_ttl)
          assert :ok = store.replace(key, expired)
          assert {:error, :invalid_resume} = Interaction.pending(conn, token, subject: subject)
          assert {:error, :invalid_resume} = Interaction.decide(conn, id, :allow, subject)
          assert {:ok, ^expired} = store.fetch(key)
        end)
      end

      if ecto?, do: @tag(:ecto)

      test "decide does not call subject functions for cross-origin requests with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = decision_conn()
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")
        subject = fn _ -> flunk("subject function was called for a cross-origin request") end

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)

          for {header, value} <- [
                {"sec-fetch-site", "cross-site"},
                {"sec-fetch-site", "same-site"},
                {"origin", "https://attacker.example"},
                {"origin", "http://issuer.example.com"},
                {"origin", "https://issuer.example.com:8443"}
              ] do
            cross_origin = put_req_header(conn, header, value)
            assert {:error, :cross_origin} = Interaction.decide(cross_origin, id, :allow, subject)
            assert {:ok, ^original} = store.fetch(key)
          end
        end)
      end

      if ecto?, do: @tag(:ecto)

      test "subject function exceptions propagate without changing the entry with #{inspect(store)}" do
        store = unquote(store)
        if unquote(ecto?), do: Sandbox.checkout(TestRepo)
        decision_config(par_store: store, repo: TestRepo)
        id = park_for_decision()
        conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
        token = Interaction.view_token(conn, id)
        config = Config.resolve!(conn)
        key = Interaction.parked_key(id, "browser-1")
        subject = fn _ -> raise "subject lookup failed" end

        Config.with_request_config(config, fn ->
          assert {:ok, original} = store.fetch(key)

          assert_raise RuntimeError, "subject lookup failed", fn ->
            Interaction.pending(conn, token, subject: subject)
          end

          assert {:ok, ^original} = store.fetch(key)

          assert_raise RuntimeError, "subject lookup failed", fn ->
            Interaction.decide(conn, id, :allow, subject)
          end

          assert {:ok, ^original} = store.fetch(key)
        end)
      end
    end

    test "consent view raises on an option other than subject:" do
      decision_config()
      id = park_for_decision()
      conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
      token = Interaction.view_token(conn, id)

      assert_raise ArgumentError, ~r/unknown keys \[:subjct\]/, fn ->
        Interaction.pending(conn, token, subjct: "user-42")
      end

      assert_raise ArgumentError, ~r/unknown keys \[:binding\]/, fn ->
        Interaction.pending(conn, token, subject: "user-42", binding: "browser-1")
      end

      assert_raise FunctionClauseError, fn -> Interaction.pending(conn, token, %{subject: "user-42"}) end
      assert {:ok, %{resume_id: ^id}} = Interaction.pending(conn, token, subject: "user-42")
    end

    test "consent view refuses a list or map view token before any decrypt call" do
      decision_config()
      id = park_for_decision()
      conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
      token = Interaction.view_token(conn, id)

      # `?view[]=x` and `?view[k]=x` reach a host controller as a list and a map.
      for untyped <- [[token], ["x"], [], %{"k" => token}, %{}] do
        assert {{:error, :invalid_resume}, []} = pending_with_decrypted_tokens(conn, untyped)
      end

      # The same trace reports the decrypt call a binary token makes, so the
      # empty lists above come from the type check and not from the trace.
      assert {{:error, :invalid_resume}, ["x"]} = pending_with_decrypted_tokens(conn, "x")
      assert {{:ok, %{resume_id: ^id}}, [^token]} = pending_with_decrypted_tokens(conn, token)
    end

    # Runs `Interaction.pending/2` in a traced process. Returns its result and
    # the token argument of every `Plug.Crypto.decrypt/4` call it made.
    defp pending_with_decrypted_tokens(conn, token) do
      Code.ensure_loaded!(Plug.Crypto)
      trace = :trace.session_create(:interaction_view_token, self(), [])

      try do
        assert :trace.function(trace, {Plug.Crypto, :decrypt, 4}, true, [:global]) == 1

        task =
          Task.async(fn ->
            receive do
              :run -> Interaction.pending(conn, token)
            end
          end)

        assert :trace.process(trace, task.pid, true, [:call]) == 1
        send(task.pid, :run)
        result = Task.await(task)

        delivered = :trace.delivered(trace, :all)
        assert_receive {:trace_delivered, :all, ^delivered}
        {result, decrypted_tokens(task.pid, [])}
      after
        :trace.session_destroy(trace)
      end
    end

    defp decrypted_tokens(pid, tokens) do
      receive do
        {:trace, ^pid, :call, {Plug.Crypto, :decrypt, [_key_base, _salt, token, _opts]}} ->
          decrypted_tokens(pid, [token | tokens])
      after
        0 -> Enum.reverse(tokens)
      end
    end

    test "consent handles require the endpoint secret key base" do
      decision_config()
      id = park_for_decision()
      assert_raise ArgumentError, ~r/conn.secret_key_base/, fn -> Interaction.view_token(decision_conn(), id) end
      assert_raise ArgumentError, ~r/conn.secret_key_base/, fn -> Interaction.pending(decision_conn(), "token") end
      conn = Map.put(decision_conn(), :secret_key_base, String.duplicate("view-secret", 8))
      assert_raise ArgumentError, ~r/invalid resume id/, fn -> Interaction.view_token(conn, "invalid") end
    end

    test "decide refuses other browsers and subjects without changing the entry" do
      decision_config()
      id = park_for_decision()
      key = Interaction.parked_key(id, "browser-1")
      assert {:ok, original} = PARStore.fetch(key)
      assert original["subject"] == "user-42"
      assert is_binary(original["consent_binding"])
      refute Map.has_key?(original, "consent_decision")

      assert {:error, :invalid_resume} = Interaction.decide(decision_conn("browser-2"), id, :deny, "user-42")
      assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :deny, "user-43")
      assert {:ok, ^original} = PARStore.fetch(key)
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      resumed = call_query(%{"resume" => id})
      assert is_binary(location_query(resumed)["code"])
      assert_received {:consent_decision, :allow}

      assert %{subject: "user-42", consent_binding: hash, consent_decision: "allow"} =
               resumed.private.attesto_phoenix_resumed_interaction

      assert hash == original["consent_binding"]
      assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :deny, "user-42")
      assert call_query(%{"resume" => id}).status == 400
    end

    test "decide refuses a cross-origin request before reading the store" do
      decision_config()
      id = park_for_decision()
      key = Interaction.parked_key(id, "browser-1")
      assert {:ok, original} = PARStore.fetch(key)

      for {header, value} <- [
            {"sec-fetch-site", "cross-site"},
            {"sec-fetch-site", "same-site"},
            {"origin", "https://attacker.example"},
            {"origin", "http://issuer.example.com"},
            {"origin", "https://issuer.example.com:8443"}
          ] do
        conn = put_req_header(decision_conn(), header, value)
        assert {:error, :cross_origin} = Interaction.decide(conn, id, :allow, "user-42")
      end

      assert {:ok, ^original} = PARStore.fetch(key)

      conn =
        decision_conn()
        |> put_req_header("sec-fetch-site", "same-origin")
        |> put_req_header("origin", "https://ISSUER.example.com")

      assert :ok = Interaction.decide(conn, id, :allow, "user-42")
      assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
      assert_received {:consent_decision, :allow}
    end

    test "same_origin_request?/1 applies the decision's origin rule to any POST" do
      decision_config()

      assert Interaction.same_origin_request?(decision_conn())
      assert Interaction.same_origin_request?(put_req_header(decision_conn(), "sec-fetch-site", "same-origin"))

      for {header, value} <- [
            {"sec-fetch-site", "cross-site"},
            {"sec-fetch-site", "same-site"},
            {"origin", "null"},
            {"origin", "https://attacker.example"},
            {"origin", "http://issuer.example.com"},
            {"origin", "https://issuer.example.com:8443"},
            {"origin", "https://issuer.example.com/"}
          ] do
        refute Interaction.same_origin_request?(put_req_header(decision_conn(), header, value))
      end

      refute Interaction.same_origin_request?(delete_req_header(decision_conn(), "origin"))

      reached =
        :post
        |> Plug.Test.conn("http://localhost:4000/logout")
        |> put_req_header("origin", "http://localhost:4000")
        |> with_config()

      refute Interaction.same_origin_request?(reached)
    end

    test "decide refuses the reached origin when it differs from the issuer" do
      decision_config()
      id = park_for_decision()

      reached =
        :post
        |> Plug.Test.conn("http://localhost:4000/consent")
        |> put_req_header("x-browser", "browser-1")
        |> put_req_header("origin", "http://localhost:4000")
        |> put_req_header("sec-fetch-site", "same-origin")
        |> with_config()

      assert {:error, :cross_origin} = Interaction.decide(reached, id, :allow, "user-42")

      other_port =
        :post
        |> Plug.Test.conn("http://localhost:4000/consent")
        |> put_req_header("x-browser", "browser-1")
        |> put_req_header("origin", "http://localhost:4001")
        |> with_config()

      assert {:error, :cross_origin} = Interaction.decide(other_port, id, :deny, "user-42")
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
      assert_received {:consent_decision, :allow}
    end

    test "decide refuses null and absent Origin even with same-origin Fetch Metadata" do
      decision_config()
      id = park_for_decision()
      key = Interaction.parked_key(id, "browser-1")
      assert {:ok, original} = PARStore.fetch(key)

      cross_site =
        decision_conn()
        |> put_req_header("origin", "null")
        |> put_req_header("sec-fetch-site", "cross-site")

      assert {:error, :cross_origin} = Interaction.decide(cross_site, id, :allow, "user-42")
      assert {:ok, ^original} = PARStore.fetch(key)

      same_origin =
        decision_conn()
        |> put_req_header("origin", "null")
        |> put_req_header("sec-fetch-site", "same-origin")

      assert {:error, :cross_origin} = Interaction.decide(same_origin, id, :allow, "user-42")
      absent = delete_req_header(same_origin, "origin")
      assert {:error, :cross_origin} = Interaction.decide(absent, id, :allow, fn _ -> flunk("subject lookup ran") end)
      assert {:ok, ^original} = PARStore.fetch(key)
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
      assert_received {:consent_decision, :allow}
    end

    test "decide from a browser with no binding value is invalid_resume, not an exception" do
      decision_config()
      id = park_for_decision()
      key = Interaction.parked_key(id, "browser-1")
      assert {:ok, original} = PARStore.fetch(key)

      no_binding =
        :post |> Plug.Test.conn("/consent") |> put_req_header("origin", "https://issuer.example.com") |> with_config()

      assert {:error, :invalid_resume} = Interaction.decide(no_binding, id, :allow, "user-42")
      assert {:ok, ^original} = PARStore.fetch(key)
    end

    test "decide refuses entries parked without a subject and preserves park/2 resume" do
      id = park!()
      key = Interaction.parked_key(id, "browser-1")
      assert {:ok, original} = PARStore.fetch(key)
      assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert {:ok, ^original} = PARStore.fetch(key)
      resumed = call_query(%{"resume" => id})
      assert is_binary(location_query(resumed)["code"])

      assert %{subject: nil, consent_binding: nil, consent_decision: nil} =
               resumed.private.attesto_phoenix_resumed_interaction
    end

    test "a recorded Deny is answered before authentication, even when the session went stale" do
      decision_config()
      id = park_for_decision(%{"max_age" => "60", "state" => "stale"})
      assert :ok = Interaction.decide(decision_conn(), id, :deny, "user-42")

      # While the End-User was on the consent page the session aged past
      # max_age; authenticating now would mean a login detour.
      put_config(
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        consent: &consent_with_decision/3,
        authenticate_resource_owner: fn _conn, _request, _opts ->
          send(self(), :authenticated_on_deny)
          {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second) - 3_600}}
        end
      )

      assert %{"error" => "access_denied", "state" => "stale"} = location_query(call_query(%{"resume" => id}))
      refute_received :authenticated_on_deny
      refute_received {:consent_decision, _decision}
      assert TestStore.count() == 0
      assert call_query(%{"resume" => id}).status == 400
    end

    test "two consent pages in one browser have separate Allow and Deny decisions" do
      decision_config()
      allow_id = park_for_decision(%{"state" => "allow-page"})
      deny_id = park_for_decision(%{"state" => "deny-page"})
      assert :ok = Interaction.decide(decision_conn(), allow_id, :allow, "user-42")
      assert :ok = Interaction.decide(decision_conn(), deny_id, :deny, "user-42")

      assert %{"error" => "access_denied", "state" => "deny-page"} =
               location_query(call_query(%{"resume" => deny_id}))

      refute_received {:consent_decision, _decision}
      assert TestStore.count() == 0
      assert %{"code" => code, "state" => "allow-page"} = location_query(call_query(%{"resume" => allow_id}))
      assert is_binary(code)
      assert_received {:consent_decision, :allow}
      assert TestStore.count() == 1
    end

    test "a second decide replaces the first" do
      decision_config()
      id = park_for_decision()
      assert :ok = Interaction.decide(decision_conn(), id, :deny, "user-42")
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert is_binary(location_query(call_query(%{"resume" => id}))["code"])
      assert_received {:consent_decision, :allow}
    end

    test "a changed effective scope ignores Allow and re-parking clears the decision" do
      decision_config(
        authorize_scope: fn _client, _scopes -> {:ok, Process.get(:effective_scope, ~w(openid profile))} end
      )

      id = park_for_decision()
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      Process.put(:effective_scope, ~w(openid))
      assert call_query(%{"resume" => id}).resp_body == "consent"
      assert_received {:consent_decision, nil}
      assert_received {:consent_parked, next_id}
      assert {:ok, next_entry} = PARStore.fetch(Interaction.parked_key(next_id, "browser-1"))
      assert next_entry["subject"] == "user-42"
      refute Map.has_key?(next_entry, "consent_decision")
      assert :ok = Interaction.decide(decision_conn(), next_id, :allow, "user-42")
      resumed = call_query(%{"resume" => next_id})
      assert %{"code" => code} = location_query(resumed)
      assert TestStore.peek(code).data.scope == ~w(openid)
      assert_received {:consent_decision, :allow}
    end

    test "a changed authenticated subject ignores Allow" do
      decision_config(
        authenticate_resource_owner: fn _conn, _request, _opts ->
          {:authenticated, %{subject: Process.get(:current_subject, "user-42"), auth_time: System.system_time(:second)}}
        end
      )

      id = park_for_decision()
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
      Process.put(:current_subject, "user-43")
      assert call_query(%{"resume" => id}).resp_body == "consent"
      assert_received {:consent_decision, nil}
      assert_received {:consent_parked, next_id}
      assert {:ok, %{"subject" => "user-43"} = entry} = PARStore.fetch(Interaction.parked_key(next_id, "browser-1"))
      refute Map.has_key?(entry, "consent_decision")
      assert TestStore.count() == 0
    end

    test "re-parking a matching resumed request never carries over its decision" do
      decision_config()
      id = park_for_decision()
      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")

      decision_config(
        consent: fn conn, request, subject ->
          assert :allow = Interaction.consent_decision(conn, request, subject)

          for opts <- [[], [subject: subject.subject]] do
            assert {:ok, next_id} = Interaction.park(conn, request, opts)
            assert {:ok, entry} = PARStore.fetch(Interaction.parked_key(next_id, "browser-1"))
            refute Map.has_key?(entry, "consent_decision")
            assert entry["subject"] == opts[:subject]
          end

          {:halt, send_resp(conn, 200, "consent")}
        end
      )

      assert call_query(%{"resume" => id}).resp_body == "consent"
    end

    test "decide and resume both refuse an expired consent entry" do
      decision_config()
      id = park_for_decision()
      key = Interaction.parked_key(id, "browser-1")
      [{^key, entry, _expires_at}] = :ets.lookup(:attesto_phoenix_interactions, key)
      :ets.insert(:attesto_phoenix_interactions, {key, entry, System.system_time(:second) - 1})
      assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert call_query(%{"resume" => id}).status == 400
    end

    test "decide refuses unknown or malformed ids and subjects" do
      decision_config()
      id = park_for_decision()

      for bad_id <- ["unknown", "", nil, []] do
        assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), bad_id, :allow, "user-42")
      end

      for subject <- [nil, "", 42] do
        assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :allow, subject)
      end

      assert :ok = Interaction.decide(decision_conn(), id, :allow, "user-42")
    end

    test "decide requires replace/2 and a browser binding" do
      put_config(par_store: TakeLosesPARStore, interaction_browser_binding: &__MODULE__.browser_binding/1)

      assert_raise ArgumentError, ~r/:par_store must implement atomic replace\/2/, fn ->
        Interaction.decide(decision_conn(), "id", :allow, "user-42")
      end

      put_config([])

      assert_raise ArgumentError, ~r/:interaction_browser_binding must be configured/, fn ->
        Interaction.decide(decision_conn(), "id", :allow, "user-42")
      end
    end

    test "a take between decide's fetch and replace refuses the decision without recreating the entry" do
      decision_config(par_store: TakenBeforeReplacePARStore)
      id = park_for_decision()
      assert {:error, :invalid_resume} = Interaction.decide(decision_conn(), id, :allow, "user-42")
      assert :error = PARStore.fetch(Interaction.parked_key(id, "browser-1"))
      assert call_query(%{"resume" => id}).status == 400
    end

    test "park/3 rejects an invalid subject" do
      for subject <- [nil, "", 42] do
        decision_config(consent: fn conn, request, _subject -> Interaction.park(conn, request, subject: subject) end)
        assert_raise ArgumentError, ~r/:subject must be a non-empty binary/, fn -> call_query(valid_params()) end
      end
    end

    test "prompt=none still converts a consent halt to consent_required" do
      decision_config()
      assert %{"error" => "consent_required"} = location_query(call_query(valid_params(%{"prompt" => "none"})))
      assert_received {:consent_decision, nil}
    end

    test "request_params merges query and parsed body without path parameters" do
      conn = Plug.Test.conn(:post, "/oauth/authorize?state=query&login_hint=user")
      assert Interaction.request_params(conn) == %{"state" => "query", "login_hint" => "user"}

      conn = %{conn | body_params: %{"state" => "body"}, params: %{"path_only" => "ignored"}}
      assert Interaction.request_params(conn) == %{"state" => "body", "login_hint" => "user"}
    end

    defp call_query(params, browser \\ "browser-1") do
      :get
      |> Plug.Test.conn("/oauth/authorize?" <> URI.encode_query(params))
      |> Map.put(:scheme, :https)
      |> put_req_header("x-browser", browser)
      |> with_config()
      |> AuthorizeController.authorize(params)
    end

    defp park!(params \\ %{}, overrides \\ []) do
      put_config(
        Keyword.merge(
          [
            authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
            interaction_browser_binding: &__MODULE__.browser_binding/1
          ],
          overrides
        )
      )

      conn = call_query(valid_params(params))
      assert conn.resp_body == "login"
      assert_received {:parked, resume_id}
      assert_received {:auth_opts, %{resumed: false}}
      resume_id
    end

    test "both callbacks can read the original POST parameters after resume" do
      params = valid_params(%{"login_hint" => "person@example.com", "state" => "body"})

      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        consent: fn conn, _request, subject ->
          send(self(), {:consent_params, Interaction.request_params(conn)})
          {:consented, subject}
        end
      )

      conn =
        :post
        |> Plug.Test.conn("/oauth/authorize?state=query", params)
        |> Map.put(:body_params, params)
        |> Map.put(:scheme, :https)
        |> put_req_header("x-browser", "browser-1")
        |> with_config()
        |> AuthorizeController.authorize(params)

      assert conn.resp_body == "login"
      assert_received {:auth_params, ^params}
      assert_received {:parked, resume_id}
      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
      assert_received {:auth_params, ^params}
      assert_received {:consent_params, ^params}
    end

    test "PAR parameters retain the reference through parking and are resolved again" do
      uri = "urn:ietf:params:oauth:request_uri:accessor"
      params = %{"client_id" => @client_id, "request_uri" => uri}
      :ok = PARStore.put(uri, valid_params(), 60)

      put_config(
        par_store: PARStore,
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        consent: fn conn, request, subject ->
          assert Interaction.request_params(conn) == params
          assert request.state == "pushed-state"
          {:consented, subject}
        end
      )

      assert call_query(params).resp_body == "login"
      assert_received {:auth_params, ^params}
      assert_received {:parked, resume_id}
      assert {:ok, _stored} = PARStore.take(uri)
      :ok = PARStore.put(uri, valid_params(%{"state" => "pushed-state"}), 60)
      assert %{"code" => code, "state" => "pushed-state"} = location_query(call_query(%{"resume" => resume_id}))
      assert is_binary(code)
      assert_received {:auth_params, ^params}
      assert :error = PARStore.fetch(uri)
    end

    test "consent can park a fresh request and resume after authentication" do
      params = valid_params(%{"prompt" => "login"})

      put_config(
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authenticate_resource_owner: fn _conn, _request, opts ->
          send(self(), {:auth_opts, opts})
          auth_time = opts.parked_at || System.system_time(:second)
          {:authenticated, %{subject: "user-42", auth_time: auth_time}}
        end,
        consent: &__MODULE__.park_consent_once/3
      )

      assert call_query(params).resp_body == "consent"
      assert_received {:consent_params, ^params}
      assert_received {:consent_parked, resume_id}
      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
      assert_received {:auth_opts, %{resumed: true, force_reauth: true, parked_at: parked_at}}
      assert is_integer(parked_at)
      assert_received {:consent_params, ^params}
    end

    test "consent parking keeps the accepted fresh login bound across a later resume" do
      put_config(
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authenticate_resource_owner: fn conn, _request, opts ->
          arrival = conn.private.attesto_phoenix_authorization_arrived_at
          send(self(), {:auth_opts, opts})
          send(self(), {:arrival, arrival})
          {:authenticated, %{subject: "user-42", auth_time: Process.get(:resume_auth_time, arrival - 30)}}
        end,
        consent: &__MODULE__.park_consent_once/3
      )

      assert call_query(valid_params(%{"prompt" => "login"})).resp_body == "consent"
      assert_received {:arrival, arrival}
      assert_received {:consent_parked, resume_id}
      key = Interaction.parked_key(resume_id, "browser-1")
      {:ok, entry} = PARStore.take(key)
      since = arrival - Interaction.reauthentication_allowance_seconds()
      assert entry["prompt_login_since"] == since
      assert entry["parked_at"] >= arrival

      # Move the first pass into the past to model time spent on the consent
      # page without sleeping. Keep its relative times and accepted bound.
      entry = entry |> Map.update!("parked_at", &(&1 - 120)) |> Map.update!("prompt_login_since", &(&1 - 120))
      :ok = PARStore.put(key, entry, 600)
      Process.put(:resume_auth_time, arrival - 30 - 120)
      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
      assert_received {:auth_opts, %{resumed: true, prompt_login_since: recorded_since}}
      assert recorded_since == since - 120
    end

    test "a login 90 seconds before fresh arrival is refused before consent can park" do
      put_config(
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authenticate_resource_owner: fn conn, _request, _opts ->
          {:authenticated, %{subject: "user-42", auth_time: conn.private.attesto_phoenix_authorization_arrived_at - 90}}
        end,
        consent: &__MODULE__.park_consent_once/3
      )

      assert %{"error" => "server_error"} = location_query(call_query(valid_params(%{"prompt" => "login"})))
      refute_received {:consent_parked, _id}
      assert TestStore.count() == 0
    end

    test "consent resumes accept exactly the first login bound and preserve it on re-park" do
      for offset <- [0, -1] do
        put_config(
          interaction_browser_binding: &__MODULE__.browser_binding/1,
          authenticate_resource_owner: fn conn, _request, opts ->
            send(self(), {:auth_opts, opts})
            auth_time = Process.get(:resume_auth_time, conn.private.attesto_phoenix_authorization_arrived_at - 30)
            {:authenticated, %{subject: "user-42", auth_time: auth_time}}
          end,
          consent: fn conn, request, _subject ->
            {:ok, id} = Interaction.park(conn, request)
            send(self(), {:consent_parked, id})
            {:halt, send_resp(conn, 200, "consent")}
          end
        )

        Process.delete(:resume_auth_time)
        assert call_query(valid_params(%{"prompt" => "login"})).resp_body == "consent"
        assert_received {:consent_parked, id}
        {:ok, first} = PARStore.fetch(Interaction.parked_key(id, "browser-1"))
        since = first["prompt_login_since"]
        Process.put(:resume_auth_time, since + offset)
        result = call_query(%{"resume" => id})

        if offset == 0 do
          assert result.resp_body == "consent"
          assert_received {:consent_parked, second_id}
          {:ok, second} = PARStore.fetch(Interaction.parked_key(second_id, "browser-1"))
          assert second["prompt_login_since"] == since
          assert second["parked_at"] == first["parked_at"]
          Process.put(:resume_auth_time, since - 1)
          assert %{"error" => "server_error"} = location_query(call_query(%{"resume" => second_id}))
        else
          assert %{"error" => "server_error"} = location_query(result)
          refute_received {:consent_parked, _id}
        end
      end

      assert TestStore.count() == 0
    end

    test "consent's earlier login bound does not replace the real park time for max_age" do
      for {max_age, accepted?} <- [{"0", false}, {"300", true}] do
        Process.delete(:consent_parked)

        put_config(
          interaction_browser_binding: &__MODULE__.browser_binding/1,
          authenticate_resource_owner: fn conn, _request, _opts ->
            auth_time = Process.get(:resume_auth_time, conn.private.attesto_phoenix_authorization_arrived_at - 30)
            {:authenticated, %{subject: "user-42", auth_time: auth_time}}
          end,
          consent: &__MODULE__.park_consent_once/3
        )

        Process.delete(:resume_auth_time)
        assert call_query(valid_params(%{"prompt" => "login", "max_age" => max_age})).resp_body == "consent"
        assert_received {:consent_parked, id}
        {:ok, entry} = PARStore.fetch(Interaction.parked_key(id, "browser-1"))
        Process.put(:resume_auth_time, entry["prompt_login_since"] + 30)
        result = location_query(call_query(%{"resume" => id}))
        if accepted?, do: assert(is_binary(result["code"])), else: assert(result["error"] == "server_error")
      end
    end

    test "a legacy parked entry without a login bound still requires the park time" do
      id = park!(%{"prompt" => "login"})
      key = Interaction.parked_key(id, "browser-1")
      {:ok, entry} = PARStore.take(key)
      :ok = PARStore.put(key, Map.delete(entry, "prompt_login_since"), 600)
      Process.put(:resume_auth_time, entry["parked_at"] - 1)
      assert %{"error" => "server_error"} = location_query(call_query(%{"resume" => id}))
      assert_received {:auth_opts, %{resumed: true, prompt_login_since: since}}
      assert since == entry["parked_at"]
    end

    test "the session browser binding survives login renewal and controller park/resume" do
      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &BrowserBinding.binding/1
      )

      first = call_session_query(valid_params(%{"prompt" => "login"}))
      assert first.resp_body == "login"
      assert_received {:parked, resume_id}
      binding = BrowserBinding.binding(first)
      assert is_binary(binding)

      login =
        %{}
        |> session_conn(first)
        |> configure_session(renew: true)
        |> put_session(:subject, "user-42")
        |> send_resp(200, "signed in")

      assert BrowserBinding.binding(login) == binding
      assert get_session(login, :subject) == "user-42"
      assert is_binary(location_query(call_session_query(%{"resume" => resume_id}, login))["code"])
      assert TestStore.count() == 1
    end

    test "a lost session browser binding refuses resume without using up the parked request" do
      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &BrowserBinding.binding/1
      )

      first = call_session_query(valid_params())
      assert_received {:parked, resume_id}
      dropped = %{} |> session_conn(first) |> configure_session(drop: true) |> send_resp(200, "dropped")
      refused = call_session_query(%{"resume" => resume_id}, dropped)
      assert BrowserBinding.binding(refused) != BrowserBinding.binding(first)
      assert refused.status == 400
      assert refused.resp_body =~ "belongs to another browser"
      assert location(refused) == nil
      assert is_binary(location_query(call_session_query(%{"resume" => resume_id}, first))["code"])
      assert call_session_query(%{"resume" => resume_id}, first).status == 400
    end

    @tag :ecto
    test "a consent page mints a session grant with effective scope and consumes it on resume" do
      :ok = Sandbox.checkout(TestRepo)

      put_config(
        repo: TestRepo,
        interaction_browser_binding: &BrowserBinding.binding/1,
        authenticate_resource_owner: &__MODULE__.authenticate_aged_30s/3,
        authorize_scope: fn _client, [] -> {:ok, ~w(openid profile)} end,
        consent: fn conn, request, subject ->
          resume_id = conn.params["resume"]

          case get_session(conn, :consent_grant) do
            %{"resume" => ^resume_id, "token" => token} when is_binary(resume_id) ->
              assert Interaction.request_params(conn)["prompt"] == "login"
              assert conn.params == %{"resume" => resume_id}
              assert :ok = Grants.consume(token, ConsentGrant.binding(request, subject.subject))
              {:consented, subject}

            _ ->
              {:ok, resume_id} = Interaction.park(conn, request)
              send(self(), {:consent_context, resume_id, Interaction.request_params(conn), request, subject.subject})
              {:halt, send_resp(conn, 200, "consent")}
          end
        end
      )

      params = valid_params(%{"prompt" => "login"}) |> Map.delete("scope")
      first = call_session_query(params)
      assert first.resp_body == "consent"
      assert_received {:consent_context, resume_id, ^params, request, subject}
      assert request.scope == ~w(openid profile)
      binding = ConsentGrant.binding_from_params(params, subject, scope: request.scope)
      assert {:ok, token} = Grants.mint(binding, 300)

      approval =
        %{}
        |> session_conn(first)
        |> put_session(:consent_grant, %{"resume" => resume_id, "token" => token})
        |> send_resp(200, "approved")

      resumed = call_session_query(%{"resume" => resume_id}, approval)
      assert is_binary(location_query(resumed)["code"])
      assert {:error, :consumed} = Grants.consume(token, binding)
      assert TestStore.count() == 1
    end

    defp call_session_query(params, previous \\ nil) do
      params
      |> session_conn(previous)
      |> with_config()
      |> AuthorizeController.authorize(params)
    end

    defp session_conn(params, previous) do
      conn =
        :get
        |> Plug.Test.conn("/oauth/authorize?" <> URI.encode_query(params))
        |> Map.put(:scheme, :https)
        |> Map.put(:secret_key_base, String.duplicate("session-test-secret-", 4))

      conn = if previous, do: Plug.Test.recycle_cookies(conn, previous), else: conn

      conn
      |> Plug.Session.call(Plug.Session.init(store: :cookie, key: "_interaction_test", signing_salt: "interaction"))
      |> fetch_session()
      |> fetch_query_params()
      |> BrowserBinding.call(BrowserBinding.init([]))
    end

    test "login then consent can park twice without losing parameters or the original park time" do
      resume_id = park!(%{"prompt" => "login", "max_age" => "0"}, consent: &__MODULE__.park_consent_once/3)
      parked_at = backdate_park(resume_id)
      Process.put(:resume_auth_time, parked_at + 1)

      assert call_query(%{"resume" => resume_id}).resp_body == "consent"
      assert_received {:auth_opts, %{parked_at: ^parked_at}}
      assert_received {:consent_parked, consent_id}
      assert_received {:consent_params, params}
      assert params == valid_params(%{"prompt" => "login", "max_age" => "0"})

      assert is_binary(location_query(call_query(%{"resume" => consent_id}))["code"])
      assert_received {:auth_opts, %{parked_at: ^parked_at}}
      assert_received {:consent_params, ^params}
      assert call_query(%{"resume" => consent_id}).status == 400
    end

    test "a consent resume still refuses authentication older than the original login park" do
      resume_id = park!(%{"prompt" => "login"}, consent: &__MODULE__.park_consent_once/3)
      parked_at = backdate_park(resume_id)
      Process.put(:resume_auth_time, parked_at)
      assert call_query(%{"resume" => resume_id}).resp_body == "consent"
      assert_received {:consent_parked, consent_id}

      Process.put(:resume_auth_time, parked_at - 1)
      assert %{"error" => "server_error"} = location_query(call_query(%{"resume" => consent_id}))
      assert TestStore.count() == 0
    end

    defp backdate_park(resume_id) do
      key = Interaction.parked_key(resume_id, "browser-1")
      {:ok, entry} = PARStore.take(key)
      parked_at = System.system_time(:second) - 120
      entry = entry |> Map.put("parked_at", parked_at) |> Map.put("prompt_login_since", parked_at)
      :ok = PARStore.put(key, entry, 600)
      parked_at
    end

    test "the public allowance matches fresh prompt=login and max_age checks" do
      allowance = Interaction.reauthentication_allowance_seconds()
      assert allowance == 60

      for params <- [%{"prompt" => "login"}, %{"max_age" => "0"}] do
        for {age, accepted?} <- [{allowance - 5, true}, {allowance + 5, false}] do
          put_config(
            authenticate_resource_owner: fn _conn, _request, _opts ->
              {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second) - age}}
            end
          )

          result = location_query(call_query(valid_params(params)))
          if accepted?, do: assert(is_binary(result["code"])), else: assert(result["error"] == "server_error")
        end
      end
    end

    test "prompt=login exposes park time and refuses stale, missing, or future authentication" do
      for time <- [nil, System.system_time(:second) - 30, System.system_time(:second) + 3600] do
        resume_id = park!(%{"prompt" => "login"})
        Process.put(:resume_auth_time, time)
        assert %{"error" => "server_error"} = location_query(call_query(%{"resume" => resume_id}))
        assert_received {:auth_opts, %{resumed: true, parked_at: parked_at, force_reauth: true}}
        assert is_integer(parked_at)
      end
    end

    test "prompt=login accepts authentication at park time, including combined max_age" do
      for extra <- [%{}, %{"max_age" => "0"}] do
        resume_id = park!(Map.put(extra, "prompt", "login"))
        Process.put(:resume_auth_time, System.system_time(:second))
        assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
        assert_received {:auth_opts, %{resumed: true, parked_at: parked_at}}
        assert is_integer(parked_at)
      end
    end

    test "a parked request resumes once, with auth_opts.resumed, and issues the code" do
      resume_id = park!()

      conn = call_query(%{"resume" => resume_id})

      assert_received {:auth_opts, %{resumed: true, prompt: []}}
      assert %{"code" => code, "state" => "xyz"} = location_query(conn)
      assert TestStore.peek(code).data.scope == ["openid", "profile"]

      replay = call_query(%{"resume" => resume_id})
      assert replay.status == 400
      assert replay.resp_body =~ "resume reference"
      assert location(replay) == nil
    end

    test "an ordinary request reports resumed: false" do
      call(valid_params())
      assert_received {:auth_opts, %{resumed: false}}
    end

    test "another browser cannot resume or use up the parked request" do
      resume_id = park!()

      stolen = call_query(%{"resume" => resume_id}, "browser-2")
      assert stolen.status == 400
      assert location(stolen) == nil
      assert {:ok, _entry} = PARStore.fetch(Interaction.parked_key(resume_id, "browser-1"))

      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
      assert call_query(%{"resume" => resume_id}).status == 400
    end

    test "the parked key depends on both the resume id and the browser" do
      resume_id = park!()

      refute Interaction.parked_key(resume_id, "browser-1") == Interaction.parked_key(resume_id, "browser-2")
      assert :error = PARStore.fetch("urn:attesto:interaction:" <> resume_id)
      reserved = Interaction.parked_key(resume_id, "browser-2")
      assert Interaction.reserved_key?(reserved)

      :ok = ETS.put(reserved, %{"client_id" => "client-1"}, 60)

      bad_conn = call_query(%{"request_uri" => reserved, "client_id" => "client-1"})
      assert bad_conn.status == 400
      assert location(bad_conn) == nil
      assert {:ok, _kept} = PARStore.fetch(reserved)
    end

    test "resume cannot be combined with other parameters, and that attempt leaves it usable" do
      resume_id = park!()

      conn = call_query(%{"resume" => resume_id, "scope" => "openid admin"})
      assert conn.status == 400
      assert conn.resp_body =~ "cannot be combined"

      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
    end

    test "an unknown or malformed resume is a direct error" do
      put_config(interaction_browser_binding: &__MODULE__.browser_binding/1)

      for resume <- ["never-issued", ""] do
        conn = call_query(%{"resume" => resume})
        assert conn.status == 400
        assert location(conn) == nil
      end
    end

    test "an expired parked request cannot be resumed" do
      resume_id = park!(%{}, interaction_ttl: 1)
      Process.sleep(1_100)

      assert call_query(%{"resume" => resume_id}).status == 400
    end

    test "a parked PAR request expires at par_ttl even within a longer interaction_ttl" do
      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        par_ttl: 1,
        interaction_ttl: 60
      )

      request_uri = "urn:ietf:params:oauth:request_uri:parked-par-ttl"
      :ok = PARStore.put(request_uri, valid_params(), 1)

      conn = call_query(%{"client_id" => @client_id, "request_uri" => request_uri})
      assert conn.resp_body == "login"
      assert_received {:parked, resume_id}

      Process.sleep(1_100)

      resumed = call_query(%{"resume" => resume_id})
      assert resumed.status == 400
      assert location(resumed) == nil
      assert JSON.decode!(resumed.resp_body)["error"] == "invalid_request_uri"
    end

    test "a resumed request is validated again: the scope policy still applies" do
      resume_id = park!()

      put_config(
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end
      )

      assert %{"error" => "invalid_scope"} = location_query(call_query(%{"resume" => resume_id}))
    end

    test "a parked key is refused as a request_uri" do
      resume_id = park!()

      conn = call(%{"client_id" => @client_id, "request_uri" => Interaction.parked_key(resume_id, "browser-1")})
      assert conn.status == 400
      assert location(conn) == nil
    end

    test "max_age=0 on a resumed request needs an authentication newer than the park" do
      resume_id = park!(%{"max_age" => "0"})
      Process.put(:resume_auth_time, System.system_time(:second) - 30)

      # 30 seconds old is inside the 60-second interval a fresh interactive
      # request gets, but it predates the park, so the resume refuses it.
      assert %{"error" => "server_error"} = location_query(call_query(%{"resume" => resume_id}))

      resume_id = park!(%{"max_age" => "0"})
      Process.put(:resume_auth_time, System.system_time(:second))
      assert is_binary(location_query(call_query(%{"resume" => resume_id}))["code"])
    end

    test "park/2 raises without a browser binding" do
      put_config(authenticate_resource_owner: &__MODULE__.park_or_authenticate/3)

      assert_raise ArgumentError, ~r/:interaction_browser_binding must be configured/, fn ->
        call_query(valid_params())
      end
    end

    test "max_age_allowance/3 is the time since the park only for a later authentication" do
      alias AttestoPhoenix.Interaction

      assert Interaction.max_age_allowance(1_000, 1_000, 1_400) == 400
      assert Interaction.max_age_allowance(1_000, 1_200, 1_400) == 400
      assert Interaction.max_age_allowance(1_000, 999, 1_400) == 0
      assert Interaction.max_age_allowance(1_000, nil, 1_400) == 0
    end
  end

  describe ":render_authorization_error (RFC 6749 §4.1.2.1)" do
    test "the host renders a non-redirectable error from the code and the library's reason" do
      test_pid = self()

      put_config(
        render_authorization_error: fn conn, error ->
          send(test_pid, {:rendered, error})

          conn
          |> put_resp_content_type("text/plain")
          |> send_resp(error.status, "host page: #{error.error}")
        end
      )

      conn = call(valid_params(%{"redirect_uri" => "https://evil.example/steal", "state" => "<script>"}))

      assert conn.status == 400
      assert conn.resp_body == "host page: invalid_request"
      assert get_resp_header(conn, "location") == []

      assert_received {:rendered,
                       %AttestoPhoenix.OAuthError{
                         error: :invalid_request,
                         error_description: "redirect_uri is not registered for this client",
                         status: 400
                       } = error}

      # The error carries nothing the request supplied.
      refute inspect(error) =~ "evil.example"
      refute inspect(error) =~ "<script>"
    end

    test "every non-redirectable error goes through the callback" do
      test_pid = self()

      put_config(
        render_authorization_error: fn conn, error ->
          send(test_pid, {:rendered, error.error, error.error_description})
          send_resp(conn, 400, "")
        end
      )

      valid_params() |> Map.delete("client_id") |> call()
      assert_received {:rendered, :invalid_request, "client_id is invalid"}

      valid_params() |> Map.delete("redirect_uri") |> call()
      assert_received {:rendered, :invalid_request, "redirect_uri is required"}

      call(%{"client_id" => @client_id, "request_uri" => "urn:ietf:params:oauth:request_uri:unknown"})
      assert_received {:rendered, :invalid_request_uri, "the request_uri is unknown or has expired"}

      build_conn()
      |> Map.put(:scheme, :http)
      |> with_config()
      |> AuthorizeController.authorize(valid_params())

      assert_received {:rendered, :invalid_request, "TLS required"}
    end

    test "a redirectable error does not use the callback" do
      test_pid = self()
      put_config(render_authorization_error: fn conn, _error -> send(test_pid, :rendered) && conn end)

      conn = call(valid_params(%{"response_type" => "token"}))

      assert %{"error" => "unsupported_response_type"} = location_query(conn)
      refute_received :rendered
    end

    test "a callback that sends nothing falls back to the built-in page" do
      put_config(render_authorization_error: fn conn, _error -> conn end)

      log =
        ExUnit.CaptureLog.capture_log(
          [
            format: "$message $metadata\n",
            metadata: [:callback, :consequence, :action, :termination, :work, :continuation, :detail]
          ],
          fn ->
            conn = call(valid_params(%{"redirect_uri" => "https://evil.example/steal"}))

            assert conn.status == 400
            assert JSON.decode!(conn.resp_body)["error_description"] == "redirect_uri is not registered for this client"
          end
        )

      assert log =~ "error renderer did not return a sent connection"
      assert log =~ "detail=authorization error render callback did not send a response"
    end

    test "unset, the built-in page is unchanged" do
      conn = call(valid_params(%{"redirect_uri" => "https://evil.example/steal"}))

      assert conn.status == 400
      assert get_resp_header(conn, "content-type") == ["application/json; charset=utf-8"]

      assert JSON.decode!(conn.resp_body) == %{
               "error" => "invalid_request",
               "error_description" => "redirect_uri is not registered for this client"
             }
    end
  end

  describe "request parameter (OIDC Core §3.1.2.6, RFC 6749 §3.1)" do
    test "a server with no :client_jwks answers request_not_supported" do
      conn = call(valid_params(%{"request" => "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}))

      assert %{"error" => "request_not_supported", "state" => "xyz"} = location_query(conn)
    end

    test "a supporting server answers a client with no keys invalid_request_object" do
      put_config(client_jwks: fn _client -> nil end)

      conn = call(valid_params(%{"request" => "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"}))

      assert %{"error" => "invalid_request_object"} = location_query(conn)
    end

    test "a repeated request parameter is invalid_request, and an empty one is ignored" do
      conn = call(valid_params(%{"request" => ["a.b.c", "d.e.f"]}))
      assert %{"error" => "invalid_request"} = location_query(conn)

      conn = call(valid_params(%{"request" => ""}))
      assert is_binary(location_query(conn)["code"])
    end
  end

  for parameter <- ~w(client_id redirect_uri response_type scope state nonce code_challenge
                       code_challenge_method prompt acr_values response_mode id_token_hint
                       login_hint dpop_jkt request request_uri claims max_age),
      {kind, value} <- [list: ["x"], map: %{"value" => "x"}] do
    test "JSON authorization refuses #{parameter} as #{kind} before consent or issuance" do
      put_config(consent: fn _, _, _ -> flunk("consent called for malformed input") end)
      params = valid_params(%{unquote(parameter) => unquote(Macro.escape(value))})

      conn =
        Plug.Test.conn(:post, "https://issuer.example.com/oauth/authorize", JSON.encode!(params))
        |> put_req_header("content-type", "application/json")
        |> Plug.Parsers.call(
          Plug.Parsers.init(
            parsers: [:json],
            json_decoder: JSON,
            body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
          )
        )
        |> with_config()
        |> AuthorizeController.call(:authorize)

      if unquote(parameter) in ["client_id", "redirect_uri"] do
        assert conn.status == 400
        assert conn.resp_body =~ "invalid_request"
      else
        assert location_query(conn)["error"] == "invalid_request"
      end

      assert TestStore.count() == 0
    end
  end

  describe "authorization refusal events and request sources" do
    defp observe_refusals do
      put_config(
        on_event: fn event ->
          if event.name == :authorization_failed, do: send(self(), {:refusal, event})
        end
      )
    end

    defp dispatch_authorization(method, query, body \\ nil, reader \\ true) do
      conn = Plug.Test.conn(method, "https://issuer.example.com/oauth/authorize" <> query, body)

      conn =
        if body do
          opts = [parsers: [:urlencoded, :json], json_decoder: JSON]

          opts =
            if reader,
              do: Keyword.put(opts, :body_reader, {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}),
              else: opts

          conn
          |> put_req_header("content-type", "application/x-www-form-urlencoded")
          |> Plug.Parsers.call(Plug.Parsers.init(opts))
        else
          Plug.Parsers.call(conn, Plug.Parsers.init(parsers: [:urlencoded]))
        end

      conn |> with_config() |> AuthorizeController.call(:authorize)
    end

    test "a POST query is refused before authentication even with distinct body names" do
      observe_refusals()

      for query <- ["?trace=query-sentinel", "?resource=https%3A%2F%2Fapi.example", "?prompt=none"] do
        body = URI.encode_query(valid_params())
        error = assert_raise WrapperError, fn -> dispatch_authorization(:post, query, body) end
        assert %Plug.BadRequestError{} = error.reason
        assert_received {:refusal, event}
        assert event.client_id == @client_id
        assert event.result == "invalid_request"
        assert event.metadata.reason == :query_on_post
        assert event.metadata.repeated_parameters == []
        refute_received {:refusal, _}
        refute_received {:auth_opts, _}
      end

      assert TestStore.count() == 0
    end

    test "a POST with only a guarded body still authorizes" do
      observe_refusals()
      conn = dispatch_authorization(:post, "", URI.encode_query(valid_params()))
      assert is_binary(location_query(conn)["code"])
      refute_received {:refusal, _}
    end

    test "repeated plain resources reach scope and consent policies validated and deduplicated" do
      resource = "https://api.example/resource"

      put_config(
        resource_indicators: [allowed_resources: [resource]],
        authorize_scope: fn _client, scope, resources ->
          assert resources == [resource]
          send(self(), :scope_checked)
          {:ok, scope}
        end,
        authorize_subject_scope: fn _client, _subject, scope, resources ->
          assert resources == [resource]
          send(self(), :subject_scope_checked)
          {:ok, scope}
        end,
        consent: fn _conn, request, subject ->
          assert request.resource == [resource]
          {:consented, subject}
        end
      )

      body = URI.encode_query(Map.to_list(valid_params()) ++ [{"resource", resource}, {"resource", resource}])
      result = dispatch_authorization(:post, "", body)
      assert is_binary(location_query(result)["code"])
      assert_received :scope_checked
      assert_received :subject_scope_checked
    end

    test "an empty question mark accepts the authorization body" do
      observe_refusals()
      conn = dispatch_authorization(:post, "?", URI.encode_query(valid_params()))
      assert conn.query_string == ""
      assert is_binary(location_query(conn)["code"])
      refute_received {:refusal, _}
    end

    test "bracketed authorization names emit a fixed refusal before authentication" do
      observe_refusals()

      for suffix <- ["state[]=private-sentinel", "resource%5B%5D=https%3A%2F%2Fapi.example"],
          source <- [:query, :body] do
        valid = valid_params() |> Map.delete("state") |> URI.encode_query()

        {method, query, body} =
          if source == :query,
            do: {:get, "?" <> valid <> "&" <> suffix, nil},
            else: {:post, "", valid <> "&" <> suffix}

        error = assert_raise WrapperError, fn -> dispatch_authorization(method, query, body) end
        assert %Plug.BadRequestError{} = error.reason
        assert_received {:refusal, event}
        assert event.metadata.reason == :bracketed_parameter
        assert event.result == "invalid_request"
        refute inspect(event) =~ "private-sentinel"
        refute_received {:auth_opts, _}
      end

      assert TestStore.count() == 0
    end

    test "missing body analysis emits a refusal naming a registered client only" do
      observe_refusals()

      for client <- [@client_id, "unregistered-private-sentinel"] do
        error =
          assert_raise WrapperError, fn ->
            dispatch_authorization(:post, "", URI.encode_query(valid_params(%{"client_id" => client})), false)
          end

        assert %Plug.BadRequestError{message: message} = error.reason
        assert message =~ "AttestoPhoenix.DuplicateParameterGuard.read_body/2"
        assert_received {:refusal, event}
        assert event.client_id == if(client == @client_id, do: client)
        assert event.result == "invalid_request"
        assert event.metadata.reason == :missing_body_analysis
        assert event.metadata.repeated_parameters == []
        refute inspect(event) =~ "private-sentinel"
        refute_received {:refusal, _}
      end
    end

    test "duplicates report every name without values or ambiguous client attribution" do
      observe_refusals()

      for {query, body} <- [
            {"?client_id=test-client&client_id=private-sentinel&state=a&state=state-sentinel", nil},
            {"", "client_id=test-client&client_id=private-sentinel&state=a&state=state-sentinel"},
            {"?client_id=test-client&state=a", "client_id=private-sentinel&state=state-sentinel"}
          ] do
        assert_raise WrapperError, fn -> dispatch_authorization(if(body, do: :post, else: :get), query, body) end
        assert_received {:refusal, event}
        assert event.client_id == nil
        assert event.result == "invalid_request"
        assert event.metadata.reason == :duplicate_parameter
        assert event.metadata.repeated_parameters == ["client_id", "state"]
        assert event.scope == nil
        assert event.subject == nil
        refute inspect(event) =~ "private-sentinel"
        refute inspect(event) =~ "state-sentinel"
        refute_received {:refusal, _}
      end
    end

    test "direct and redirect refusals each emit one consistent event" do
      observe_refusals()

      for {params, code, reason, client_id} <- [
            {valid_params(%{"client_id" => "unknown-private-sentinel"}), "invalid_request", :invalid_client_id, nil},
            {valid_params(%{"redirect_uri" => "https://wrong.example"}), "invalid_request",
             :redirect_uri_not_registered, @client_id},
            {valid_params(%{"scope" => "uncatalogued-private-sentinel"}), "invalid_scope", :invalid_scope, @client_id},
            {valid_params(%{"authorization_details" => "private-sentinel"}), "invalid_authorization_details",
             :invalid_authorization_details, @client_id}
          ] do
        dispatch_authorization(:get, "?" <> URI.encode_query(params))
        assert_received {:refusal, event}
        assert event.client_id == client_id
        assert event.result == code
        assert event.metadata.reason == reason
        assert event.metadata.repeated_parameters == []
        refute inspect(event) =~ "private-sentinel"
        refute_received {:refusal, _}
      end
    end

    test "an unconfigured authentication callback emits only the final refusal" do
      for {prompt, expected} <- [{"none", "login_required"}, {"login", "server_error"}] do
        put_config(
          authenticate_resource_owner: nil,
          on_event: fn event ->
            if event.name == :authorization_failed, do: send(self(), {:refusal, event})
          end
        )

        capture_log(fn -> assert location_query(call(valid_params(%{"prompt" => prompt})))["error"] == expected end)
        assert_received {:refusal, event}
        assert event.result == expected
        refute_received {:refusal, _}
      end
    end

    test "consent refusal and a malformed host result are also counted exactly once" do
      for {consent, expected} <- [
            {fn _, _, _ -> {:denied, :policy} end, "access_denied"},
            {fn _, _, _ -> :bad_return end, "server_error"}
          ] do
        put_config(
          consent: consent,
          on_event: fn event ->
            if event.name == :authorization_failed, do: send(self(), {:refusal, event})
          end
        )

        capture_log(fn -> assert location_query(call(valid_params()))["error"] == expected end)
        assert_received {:refusal, event}
        assert event.result == expected
        assert event.client_id == @client_id
        refute_received {:refusal, _}
      end
    end
  end

  describe "authenticated principal scope policy" do
    test "narrows consent and the code after authentication" do
      put_config(
        authorize_subject_scope: fn client, subject, scope, resources ->
          assert client.id == @client_id
          assert subject.subject == "user-42"
          assert scope == ~w(openid profile)
          assert resources == []
          send(self(), :principal_policy)
          {:ok, ["profile"]}
        end,
        consent: fn _conn, request, subject ->
          assert_received :principal_policy
          assert request.scope == ["profile"]
          refute request.openid?
          {:consented, subject}
        end
      )

      code = location_query(call(valid_params()))["code"]
      assert TestStore.peek(code).data.scope == ["profile"]
    end

    test "narrowing removes credential rights derived from discarded scope" do
      put_config(
        credential_configurations_supported: %{"ProfileCredential" => %{format: "dc+sd-jwt", scope: "profile"}},
        authorize_subject_scope: fn _, _, _, _ -> {:ok, ["openid"]} end
      )

      code = location_query(call(valid_params()))["code"]
      record = TestStore.peek(code)
      assert record.data.scope == ["openid"]
      refute "ProfileCredential" in Map.get(record.data.claims, "credential_configuration_ids", [])
    end

    test "refuses added scope, malformed scope, and resources before consent" do
      for result <- [
            {:ok, ["admin"]},
            {:ok, [:profile]},
            :unexpected,
            {:error, :invalid_scope},
            {:error, :invalid_target}
          ] do
        put_config(
          authorize_subject_scope: fn _, _, _, _ -> result end,
          consent: fn _, _, _ -> flunk("consent ran after a policy refusal") end
        )

        expected = if result == {:error, :invalid_target}, do: "invalid_target", else: "invalid_scope"
        assert location_query(call(valid_params()))["error"] == expected
      end

      assert TestStore.count() == 0
    end

    test "cannot grant a default after the client policy narrowed scope to empty" do
      put_config(
        authorize_scope: fn _, _ -> {:ok, []} end,
        authorize_subject_scope: fn _, _, [], [] -> {:ok, ["profile"]} end
      )

      assert location_query(call(valid_params()))["error"] == "invalid_scope"
      assert TestStore.count() == 0
    end

    test "resume reruns policy with the newly authenticated principal" do
      Process.put(:policy_subject, "first")
      on_exit(fn -> Process.delete(:policy_subject) end)

      put_config(
        interaction_browser_binding: &__MODULE__.browser_binding/1,
        authenticate_resource_owner: fn _, _, _ -> {:authenticated, %{subject: Process.get(:policy_subject)}} end,
        authorize_subject_scope: fn _, subject, scope, [] ->
          send(self(), {:principal_pass, subject.subject, scope})
          {:ok, if(subject.subject == "first", do: ["profile"], else: ["email"])}
        end,
        consent: fn conn, request, subject ->
          if conn.private[:attesto_phoenix_resumed_interaction] do
            assert request.scope == ["email"]
            {:consented, subject}
          else
            assert request.scope == ["profile"]
            {:ok, id} = Interaction.park(conn, request, subject: subject.subject)
            send(self(), {:principal_parked, id})
            {:halt, send_resp(conn, 200, "consent")}
          end
        end
      )

      assert call_query(valid_params(%{"scope" => "profile email"})).status == 200
      assert_received {:principal_pass, "first", ["profile", "email"]}
      assert_received {:principal_parked, id}
      Process.put(:policy_subject, "second")
      code = location_query(call_query(%{"resume" => id}))["code"]
      assert_received {:principal_pass, "second", ["profile", "email"]}
      assert TestStore.peek(code).data.scope == ["email"]
      assert TestStore.peek(code).data.subject == "second"
    end
  end

  describe "scope policy at the authorization endpoint (RFC 6749 §4.1.2.1, RFC 8707 §2)" do
    test "a refused scope is a redirectable invalid_scope before the resource owner is asked" do
      put_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)

      conn = call(valid_params())

      assert %{"error" => "invalid_scope", "state" => "xyz"} = query = location_query(conn)
      refute Map.has_key?(query, "code")
      refute_received {:authenticate_called, _}
    end

    test "the built-in catalog policy refuses a scope outside the catalog" do
      conn = call(valid_params(%{"scope" => "openid unlisted"}))
      assert %{"error" => "invalid_scope"} = location_query(conn)
    end

    test "prompt=none does not turn the refusal into an interaction error" do
      put_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)

      conn = call(valid_params(%{"prompt" => "none"}))
      assert %{"error" => "invalid_scope"} = location_query(conn)
    end

    test "a dynamically registered public client can be required to name exactly one resource" do
      public_client = %{id: @client_id, public?: true, dynamically_registered?: true}

      put_config(
        load_client: fn
          @client_id -> {:ok, public_client}
          _ -> {:error, :not_found}
        end,
        client_public?: fn client -> client.public? end,
        authorize_scope: fn client, scope, resources ->
          assert client == public_client
          send(self(), {:resource_policy, resources})

          if client.dynamically_registered? and client.public? and length(resources) != 1,
            do: {:error, :invalid_target},
            else: {:ok, scope}
        end
      )

      assert location_query(call(valid_params()))["error"] == "invalid_target"
      assert_received {:resource_policy, []}
      resources = ["https://issuer.example.com", "https://second.example.com"]
      assert location_query(call(valid_params(%{"resource" => resources})))["error"] == "invalid_target"
      assert_received {:resource_policy, ^resources}
      assert is_binary(location_query(call(valid_params(%{"resource" => hd(resources)})))["code"])
      assert_received {:resource_policy, ["https://issuer.example.com"]}
    end

    test "a three-argument policy sees the resources and may answer invalid_target" do
      test_pid = self()

      put_config(
        authorize_scope: fn _client, requested, resources ->
          send(test_pid, {:scope_policy, requested, resources})
          {:error, :invalid_target}
        end
      )

      conn = call(valid_params(%{"resource" => "https://issuer.example.com"}))

      assert %{"error" => "invalid_target", "state" => "xyz"} = location_query(conn)
      assert_received {:scope_policy, ["openid", "profile"], ["https://issuer.example.com"]}
    end

    test "a narrowed scope is what consent sees and what the code is bound to" do
      put_config(authorize_scope: fn _client, requested -> {:ok, requested -- ["profile"]} end)

      conn = call(valid_params())
      code = location_query(conn)["code"]

      assert TestStore.peek(code).data.scope == ["openid"]
    end

    test "a request without scope takes the policy's default (RFC 6749 §3.3)" do
      test_pid = self()

      put_config(
        authorize_scope: fn _client, requested ->
          send(test_pid, {:policy_saw, requested})
          {:ok, ["profile"]}
        end
      )

      conn = valid_params() |> Map.drop(["scope", "nonce"]) |> call()
      assert_received {:policy_saw, []}

      code = location_query(conn)["code"]
      assert is_binary(code), "expected a code, got #{inspect(location_query(conn))}"
      assert TestStore.peek(code).data.scope == ["profile"]
    end

    test "a policy that adds a scope is refused" do
      put_config(authorize_scope: fn _client, requested -> {:ok, requested ++ ["admin"]} end)

      conn = call(valid_params())
      assert %{"error" => "invalid_scope"} = location_query(conn)
    end
  end

  describe "default resource for a request naming none (resource_indicators :default_resources_for)" do
    @default_resource "https://issuer.example.com/mcp/reports"

    defp put_default_resource_config(default_fun, extra \\ []) do
      put_config(
        Keyword.merge(
          [
            resource_indicators: [
              allowed_resources: [@default_resource],
              default_resources_for: default_fun
            ]
          ],
          extra
        )
      )
    end

    test "binds the host's default to the code when the request carries no resource" do
      test_pid = self()

      put_default_resource_config(fn client, scope ->
        send(test_pid, {:default_resources_for, client, scope})
        [@default_resource]
      end)

      code = location_query(call(valid_params()))["code"]

      assert is_binary(code)
      assert TestStore.peek(code).data.resource == [@default_resource]
      assert_received {:default_resources_for, %{id: @client_id}, ["openid", "profile"]}
    end

    test "a request without scope resolves its default from the policy's scope (RFC 6749 §3.3)" do
      test_pid = self()

      put_default_resource_config(
        fn _client, scope ->
          send(test_pid, {:default_resources_for, scope})
          if "reports" in scope, do: [@default_resource], else: []
        end,
        authorize_scope: fn _client, requested -> {:ok, if(requested == [], do: ["reports"], else: requested)} end
      )

      code = valid_params() |> Map.drop(["scope", "nonce"]) |> call() |> location_query() |> Map.get("code")

      assert is_binary(code)
      assert_received {:default_resources_for, ["reports"]}
      assert %{scope: ["reports"], resource: [@default_resource]} = TestStore.peek(code).data
    end

    test "consent, the principal's policy, and the private context see the defaulted resource" do
      test_pid = self()

      put_default_resource_config(fn _client, _scope -> [@default_resource] end,
        authorize_subject_scope: fn _client, _subject, scope, resources ->
          send(test_pid, {:subject_policy, resources})
          {:ok, scope}
        end,
        consent: fn _conn, request, subject ->
          send(test_pid, {:consent, request.resource})
          {:consented, subject}
        end
      )

      assert is_binary(location_query(call(valid_params()))["code"])
      assert_received {:subject_policy, [@default_resource]}
      assert_received {:consent, [@default_resource]}
    end

    test "an explicit resource wins and the callback is not invoked" do
      test_pid = self()
      explicit = "https://issuer.example.com"

      put_default_resource_config(fn _client, _scope ->
        send(test_pid, :default_resources_for)
        [@default_resource]
      end)

      code = location_query(call(valid_params(%{"resource" => explicit})))["code"]

      assert TestStore.peek(code).data.resource == [explicit]
      refute_received :default_resources_for
    end

    test "a default the client may not target is invalid_target, like a requested one, before login" do
      test_pid = self()

      put_default_resource_config(fn _client, _scope -> ["https://elsewhere.example.com/mcp"] end,
        authenticate_resource_owner: fn _conn, _request, _opts ->
          send(test_pid, {:authenticate_called, :default})
          {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second)}}
        end
      )

      default_query = location_query(call(valid_params()))
      refute_received {:authenticate_called, :default}
      explicit_query = location_query(call(valid_params(%{"resource" => "https://elsewhere.example.com/mcp"})))

      assert %{"error" => "invalid_target", "state" => "xyz"} = default_query
      refute Map.has_key?(default_query, "code")
      assert explicit_query["error"] == default_query["error"]
    end

    test "a per-client allowance admits the default exactly as it admits a requested resource" do
      put_config(
        resource_indicators: [
          allowed_resources_for: fn %{id: @client_id} -> [@default_resource] end,
          default_resources_for: fn _client, _scope -> [@default_resource] end
        ]
      )

      code = location_query(call(valid_params()))["code"]
      assert TestStore.peek(code).data.resource == [@default_resource]
    end

    test "a malformed default is invalid_target and logged without its value" do
      for bad <- [["not a uri"], ["https://issuer.example.com/mcp#fragment"], [:not_a_string]] do
        put_default_resource_config(fn _client, _scope -> bad end)

        log =
          capture_log(fn ->
            assert %{"error" => "invalid_target", "state" => "xyz"} = location_query(call(valid_params()))
          end)

        assert log =~ "default_resources_for returned an entry that is not an absolute resource URI"
        refute log =~ "not a uri"
      end
    end

    test "a three-argument scope policy is asked again with the default and may narrow for it" do
      test_pid = self()

      put_default_resource_config(fn _client, _scope -> [@default_resource] end,
        authorize_scope: fn _client, requested, resources ->
          send(test_pid, {:scope_policy, requested, resources})
          if resources == [@default_resource], do: {:ok, requested -- ["profile"]}, else: {:ok, requested}
        end
      )

      code = location_query(call(valid_params()))["code"]

      assert_received {:scope_policy, ["openid", "profile"], []}
      assert_received {:scope_policy, ["openid", "profile"], [@default_resource]}
      assert %{scope: ["openid"], resource: [@default_resource]} = TestStore.peek(code).data
    end

    test "a three-argument scope policy refusing the default refuses before the resource owner is asked" do
      test_pid = self()

      put_default_resource_config(fn _client, _scope -> [@default_resource] end,
        authorize_scope: fn _client, requested, resources ->
          if resources == [], do: {:ok, requested}, else: {:error, :invalid_target}
        end,
        authenticate_resource_owner: fn _conn, _request, _opts ->
          send(test_pid, {:authenticate_called, :policy})
          {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second)}}
        end
      )

      assert %{"error" => "invalid_target", "state" => "xyz"} = location_query(call(valid_params()))
      refute_received {:authenticate_called, _}
    end

    test "the second policy answer may not add scope" do
      put_default_resource_config(fn _client, _scope -> [@default_resource] end,
        authorize_scope: fn _client, requested, resources ->
          if resources == [], do: {:ok, requested}, else: {:ok, requested ++ ["email"]}
        end
      )

      assert %{"error" => "invalid_scope"} = location_query(call(valid_params()))
    end

    test "an empty default keeps the audience default" do
      put_default_resource_config(fn _client, _scope -> [] end)

      code = location_query(call(valid_params()))["code"]
      assert TestStore.peek(code).data.resource == []
    end

    test "without the callback a request naming no resource is unchanged" do
      put_config(resource_indicators: [allowed_resources: [@default_resource]])

      code = location_query(call(valid_params()))["code"]
      assert TestStore.peek(code).data.resource == []
    end

    test "a callback that breaks its return contract raises" do
      put_default_resource_config(fn _client, _scope -> {:ok, [@default_resource]} end)

      assert_raise RuntimeError, ~r/default_resources_for callback violated its return contract/, fn ->
        call(valid_params())
      end
    end

    test "a resumed request is defaulted again and binds the same resource" do
      test_pid = self()

      put_default_resource_config(
        fn _client, _scope ->
          send(test_pid, :default_resources_for)
          [@default_resource]
        end,
        authenticate_resource_owner: &__MODULE__.park_or_authenticate/3,
        interaction_browser_binding: &__MODULE__.browser_binding/1
      )

      assert call_query(valid_params()).resp_body == "login"
      assert_received {:parked, resume_id}
      assert_received :default_resources_for

      code = location_query(call_query(%{"resume" => resume_id}))["code"]

      assert is_binary(code)
      assert_received :default_resources_for
      assert TestStore.peek(code).data.resource == [@default_resource]
    end

    test "a request resolved from PAR without a resource takes the default" do
      request_uri = "urn:ietf:params:oauth:request_uri:default-resource"

      put_default_resource_config(fn _client, _scope -> [@default_resource] end,
        require_pushed_authorization_requests: true,
        par_store: PARStore
      )

      :ok = PARStore.put(request_uri, valid_params(), 60)

      code = location_query(call(%{"client_id" => @client_id, "request_uri" => request_uri}))["code"]

      assert is_binary(code)
      assert TestStore.peek(code).data.resource == [@default_resource]
    end
  end

  describe "prompt=none (no interactive UI)" do
    test "the host is told the request is non-interactive" do
      call(valid_params(%{"prompt" => "none"}))

      assert_received {:auth_opts, auth_opts}
      assert auth_opts.interactive == false
      assert auth_opts.prompt == ["none"]
    end

    test "an already-authenticated subject still issues a code under prompt=none" do
      conn = call(valid_params(%{"prompt" => "none"}))

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "a host that cannot authenticate silently ({:none}) yields login_required" do
      put_config(authenticate_resource_owner: fn _conn, _request, _opts -> {:none} end)

      conn = call(valid_params(%{"prompt" => "none"}))

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "login_required"
      assert query["state"] == "xyz"
      refute Map.has_key?(query, "code")
    end

    test "a host halt to login UI is converted to login_required under prompt=none" do
      # The host MUST NOT render UI under prompt=none; even if it tries to halt
      # to its login page, the controller reports login_required instead.
      put_config(
        authenticate_resource_owner: fn conn, _request, _opts ->
          {:halt, conn |> Plug.Conn.put_resp_header("location", "/login") |> Plug.Conn.send_resp(302, "")}
        end
      )

      conn = call(valid_params(%{"prompt" => "none"}))

      assert location(conn) =~ @redirect_uri
      assert location_query(conn)["error"] == "login_required"
    end

    test "a consent halt is converted to consent_required under prompt=none" do
      put_config(
        consent: fn conn, _request, _subject ->
          {:halt,
           conn
           |> Plug.Conn.put_resp_header("location", "/consent")
           |> Plug.Conn.send_resp(302, "")}
        end
      )

      conn = call(valid_params(%{"prompt" => "none"}))

      assert location(conn) =~ @redirect_uri
      assert location_query(conn)["error"] == "consent_required"
    end

    test "denied consent is consent_required (not access_denied) under prompt=none" do
      put_config(consent: fn _conn, _request, _subject -> {:denied, :user_refused} end)

      conn = call(valid_params(%{"prompt" => "none"}))

      assert location_query(conn)["error"] == "consent_required"
    end

    test "a host {:error, :interaction_required} is reported by redirect" do
      put_config(
        authenticate_resource_owner: fn _conn, _request, _opts ->
          {:error, :interaction_required}
        end
      )

      conn = call(valid_params(%{"prompt" => "none"}))

      assert location_query(conn)["error"] == "interaction_required"
    end
  end

  describe "prompt=login (force re-authentication)" do
    test "fresh requests require auth_time within the arrival allowance" do
      for callback <- [&__MODULE__.authenticate_stale/3, &__MODULE__.authenticate_without_auth_time/3] do
        put_config(authenticate_resource_owner: callback)
        assert %{"error" => "server_error"} = location_query(call(valid_params(%{"prompt" => "login"})))
      end

      put_config(authenticate_resource_owner: &__MODULE__.authenticate_aged_30s/3)
      assert is_binary(location_query(call(valid_params(%{"prompt" => "login"})))["code"])
      assert %{"error" => "invalid_request"} = location_query(call(valid_params(%{"prompt" => "none login"})))
    end

    test "the host is told to force re-auth" do
      call(valid_params(%{"prompt" => "login"}))

      assert_received {:auth_opts, auth_opts}
      assert auth_opts.force_reauth == true
      assert auth_opts.interactive == true
    end

    test "the freshly established auth_time rides into the code claims" do
      conn = call(valid_params(%{"prompt" => "login"}))
      code = location_query(conn)["code"]

      # The stub bumps auth_time when force_reauth is set; that fresh value is
      # what the ID token must reflect (OIDC Core §2).
      record = TestStore.peek(code)
      assert abs(record.data.claims["auth_time"] - System.system_time(:second)) <= 1
    end
  end

  # ── max_age / auth_time (OIDC Core §3.1.2.1) ───────────────────────────────

  describe "max_age" do
    test "max_age is threaded to the host auth callback" do
      call(valid_params(%{"max_age" => "300"}))

      assert_received {:auth_opts, auth_opts}
      assert auth_opts.max_age == 300
    end

    test "an absent max_age is nil in the auth callback opts" do
      call(valid_params())

      assert_received {:auth_opts, auth_opts}
      assert auth_opts.max_age == nil
    end

    test "a max_age that forces re-auth carries the fresh auth_time into the code" do
      # max_age=0 means the existing authentication is always too old; the stub
      # re-authenticates and returns the fresh auth_time, which the issued code
      # must carry so the ID token's auth_time reflects the re-auth.
      conn = call(valid_params(%{"max_age" => "0"}))
      code = location_query(conn)["code"]

      assert_received {:reauth_auth_time, reauth_auth_time}
      record = TestStore.peek(code)
      assert record.data.claims["auth_time"] == reauth_auth_time
    end

    test "an interactive request whose host returns a stale authentication is a server_error" do
      # The host ignores `auth_opts.max_age` and returns its existing, years-old
      # authentication. The client cannot fix that, so it is not login_required.
      put_config(authenticate_resource_owner: &__MODULE__.authenticate_stale/3)

      conn = call(valid_params(%{"max_age" => "300"}))

      assert location_query(conn)["error"] == "server_error"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "prompt=none with an authentication older than max_age is login_required" do
      put_config(authenticate_resource_owner: &__MODULE__.authenticate_stale/3)

      conn = call(valid_params(%{"max_age" => "300", "prompt" => "none"}))

      assert location_query(conn)["error"] == "login_required"
      refute Map.has_key?(location_query(conn), "code")
    end

    test "prompt=none applies max_age exactly, without the re-authentication allowance" do
      put_config(authenticate_resource_owner: &__MODULE__.authenticate_aged_30s/3)

      # Interactive: a 30-second-old authentication satisfies max_age=0 within
      # the allowance for the hop back from the host's login.
      assert is_binary(location_query(call(valid_params(%{"max_age" => "0"})))["code"])

      # prompt=none: no re-authentication can have happened, so it is too old.
      conn = call(valid_params(%{"max_age" => "0", "prompt" => "none"}))
      assert location_query(conn)["error"] == "login_required"
    end

    test "max_age without an auth_time from the host is a server_error under either prompt" do
      put_config(authenticate_resource_owner: &__MODULE__.authenticate_without_auth_time/3)

      for extra <- [%{}, %{"prompt" => "none"}] do
        conn = call(valid_params(Map.merge(%{"max_age" => "300"}, extra)))

        assert location_query(conn)["error"] == "server_error"
        refute Map.has_key?(location_query(conn), "code")
      end
    end

    test "a host that returns no auth_time still issues a code when max_age is absent" do
      put_config(authenticate_resource_owner: &__MODULE__.authenticate_without_auth_time/3)

      assert is_binary(location_query(call(valid_params()))["code"])
    end
  end

  # ── Session Management (OIDC Session Management 1.0 §2 / §3.2) ─────────────

  describe "session_state" do
    test "a successful response carries session_state and sets the __Host- browser-state cookie" do
      put_config(session_management: [enabled: true, browser_state_secret: @browser_state_secret])

      conn = call(valid_params())
      query = location_query(conn)

      assert is_binary(query["code"])
      session_state = query["session_state"]
      assert is_binary(session_state)
      refute session_state =~ " "

      # The cookie is minted on this response (the login event) under the
      # __Host- name with the attributes __Host- + the cross-site JS-read iframe
      # require: Secure, Path=/, no Domain, SameSite=None, not HttpOnly.
      cookie = conn.resp_cookies[@browser_state_cookie]
      assert %{value: opbs, http_only: false, secure: true, same_site: "None", path: "/"} = cookie
      assert Map.get(cookie, :domain) == nil

      # The value is OP-owned: it verifies under the OP secret for this login.
      assert Attesto.SessionState.browser_state_valid?(
               @browser_state_secret,
               opbs,
               @established_binding
             )

      # And it verifies against the §3.2 recipe over the redirect_uri origin.
      [_hash, salt] = String.split(session_state, ".", parts: 2)

      assert session_state ==
               Attesto.SessionState.compute(@client_id, "https://client.example.com", opbs, salt)
    end

    test "an OP-minted cookie for the same login is reused, not rotated (unchanged)" do
      put_config(session_management: [enabled: true, browser_state_secret: @browser_state_secret])

      # A value THIS OP minted for the established login is reused untouched, so
      # a stable session recomputes `unchanged`.
      opbs = Attesto.SessionState.mint_browser_state(@browser_state_secret, @established_binding)

      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("cookie", "#{@browser_state_cookie}=#{opbs}")
        |> AuthorizeController.authorize(valid_params())

      session_state = location_query(conn)["session_state"]
      [_hash, salt] = String.split(session_state, ".", parts: 2)

      assert session_state ==
               Attesto.SessionState.compute(@client_id, "https://client.example.com", opbs, salt)

      # No re-mint: the response sets no fresh cookie value.
      refute Map.has_key?(conn.resp_cookies, @browser_state_cookie)
    end

    test "a re-auth with a newer auth_time rotates the browser state (Finding 1: changed)" do
      put_config(session_management: [enabled: true, browser_state_secret: @browser_state_secret])

      # Cookie bound to the ESTABLISHED-login auth_time.
      opbs = Attesto.SessionState.mint_browser_state(@browser_state_secret, @established_binding)

      # max_age=0 forces the stub to re-authenticate and return a NEWER
      # auth_time; the login binding changes, so the OP browser state MUST
      # rotate even though it is the same user agent + subject.
      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("cookie", "#{@browser_state_cookie}=#{opbs}")
        |> AuthorizeController.authorize(valid_params(%{"max_age" => "0"}))

      fresh = conn.resp_cookies[@browser_state_cookie]
      assert is_binary(fresh.value)
      refute fresh.value == opbs

      assert_received {:reauth_auth_time, reauth_auth_time}

      assert Attesto.SessionState.browser_state_valid?(
               @browser_state_secret,
               fresh.value,
               "user-42\n#{reauth_auth_time}\n"
             )

      # The RP that earlier held a session_state over the OLD value now
      # recomputes `changed`: the response's session_state is over the fresh
      # value, and the old value no longer produces the same hash.
      session_state = location_query(conn)["session_state"]
      [_hash, salt] = String.split(session_state, ".", parts: 2)

      assert session_state ==
               Attesto.SessionState.compute(
                 @client_id,
                 "https://client.example.com",
                 fresh.value,
                 salt
               )

      refute session_state ==
               Attesto.SessionState.compute(@client_id, "https://client.example.com", opbs, salt)
    end

    test "an injected cookie the OP never minted is rejected and rotated (Finding 2)" do
      put_config(session_management: [enabled: true, browser_state_secret: @browser_state_secret])

      # An attacker-known value set by a sibling/parent-domain origin. The OP
      # never minted it, so its MAC cannot verify: it is not trusted.
      conn =
        build_conn()
        |> Map.put(:scheme, :https)
        |> with_config()
        |> put_req_header("cookie", "#{@browser_state_cookie}=attacker-known-value")
        |> AuthorizeController.authorize(valid_params())

      fresh = conn.resp_cookies[@browser_state_cookie]
      assert is_binary(fresh.value)
      refute fresh.value == "attacker-known-value"

      assert Attesto.SessionState.browser_state_valid?(
               @browser_state_secret,
               fresh.value,
               @established_binding
             )

      # The injected value can no longer forge `unchanged`: the response's
      # session_state is over the OP-minted value, not the attacker's.
      session_state = location_query(conn)["session_state"]
      [_hash, salt] = String.split(session_state, ".", parts: 2)

      refute session_state ==
               Attesto.SessionState.compute(
                 @client_id,
                 "https://client.example.com",
                 "attacker-known-value",
                 salt
               )
    end

    test "disabled session management adds no session_state and no cookie" do
      conn = call(valid_params())
      query = location_query(conn)

      assert is_binary(query["code"])
      refute Map.has_key?(query, "session_state")
      refute Map.has_key?(conn.resp_cookies, @browser_state_cookie)
    end
  end

  # ── family_id (OAuth 2.0 Security BCP §4.13 / §4.14) ───────────────────────

  describe "family_id" do
    test "a canonical 16-byte family_id is threaded into the issued code" do
      conn = call(valid_params())
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      family_id = record.data.family_id

      assert byte_size(family_id) == 22
      assert family_id =~ ~r/\A[A-Za-z0-9_-]{22}\z/
      assert {:ok, decoded} = Base.url_decode64(family_id, padding: false)
      assert byte_size(decoded) == 16
      assert Base.url_encode64(decoded, padding: false) == family_id
    end

    test "each issued code gets a distinct family_id" do
      code1 = call(valid_params()) |> location_query() |> Map.get("code")
      code2 = call(valid_params()) |> location_query() |> Map.get("code")

      family1 = TestStore.peek(code1).data.family_id
      family2 = TestStore.peek(code2).data.family_id

      assert family1 != family2
    end

    test "the family_id survives redemption onto the grant" do
      conn = call(valid_params())
      code = location_query(conn)["code"]
      family_id = TestStore.peek(code).data.family_id

      assert {:ok, grant} =
               AuthorizationCode.redeem(TestStore, code, %{
                 redirect_uri: @redirect_uri,
                 code_verifier: @code_verifier,
                 client_id: @client_id
               })

      assert grant.family_id == family_id
    end
  end

  # ── OID4VCI authorization_details (draft-ietf-oauth-openid4vci §5) ─────────

  describe "OID4VCI authorization_details" do
    @credential_configurations_supported %{
      "UniversityDegreeCredential" => %{format: "dc+sd-jwt"}
    }

    defp authorization_details_json(entries), do: JSON.encode!(entries)

    test "openid_credential authorization_details for a supported configuration id are recorded onto the code" do
      put_config(credential_configurations_supported: @credential_configurations_supported)

      details =
        authorization_details_json([
          %{
            "type" => "openid_credential",
            "credential_configuration_id" => "UniversityDegreeCredential"
          }
        ])

      conn = call(valid_params(%{"authorization_details" => details}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      assert record.data.claims["credential_configuration_ids"] == ["UniversityDegreeCredential"]

      assert record.data.claims["attesto_phoenix.credential_authorization_details_ids"] == [
               "UniversityDegreeCredential"
             ]
    end

    @scoped_configurations %{
      "Degree" => %{format: "dc+sd-jwt", scope: "degree"},
      "OfferOnly" => %{format: "dc+sd-jwt"}
    }

    defp details_params(id, extra \\ %{}) do
      details = authorization_details_json([%{"type" => "openid_credential", "credential_configuration_id" => id}])
      valid_params(Map.put(extra, "authorization_details", details))
    end

    test "a credential the client's scope policy refuses cannot be named in authorization_details" do
      test_pid = self()

      put_config(
        credential_configurations_supported: @scoped_configurations,
        authorize_scope: fn _client, scope -> {:ok, scope -- ["degree"]} end,
        consent: fn _conn, _request, subject ->
          send(test_pid, :consent)
          {:consented, subject}
        end
      )

      query = location_query(call(details_params("Degree")))
      assert query["error"] == "invalid_authorization_details"
      refute query["code"]
      refute_received :consent

      # No scope to ask the policy about: consent decides.
      assert location_query(call(details_params("OfferOnly")))["code"]
      assert_received :consent
    end

    test "a credential the principal's ceiling refuses cannot be named in authorization_details" do
      put_config(
        credential_configurations_supported: @scoped_configurations,
        consent: fn _conn, _request, subject -> {:consented, subject} end,
        authorize_scope: fn _client, scope -> {:ok, scope} end,
        authorize_subject_scope: fn _client, _subject, scope, _resources ->
          if "degree" in scope, do: {:error, :invalid_scope}, else: {:ok, scope}
        end
      )

      assert location_query(call(details_params("Degree")))["error"] == "invalid_authorization_details"

      put_config(authorize_subject_scope: fn _client, _subject, scope, _resources -> {:ok, scope} end)
      assert location_query(call(details_params("Degree")))["code"]
    end

    test "credential authorization_details never use implicit consent" do
      put_config(
        credential_configurations_supported: @scoped_configurations,
        consent: nil,
        client_public?: fn _client -> false end
      )

      assert location_query(call(valid_params()))["code"]

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert location_query(call(details_params("OfferOnly")))["error"] == "server_error"
        end)

      assert log =~ ":consent callback"

      assert location_query(call(details_params("OfferOnly", %{"prompt" => "none"})))["error"] ==
               "consent_required"
    end

    test "direct, signed request object, and PAR requests grant the same credential entitlement" do
      details = [
        %{
          "type" => "openid_credential",
          "credential_configuration_id" => "UniversityDegreeCredential"
        }
      ]

      {request, client_jwk} = signed_request_object(%{"authorization_details" => details})

      put_config(
        credential_configurations_supported: @credential_configurations_supported,
        client_jwks: fn _client -> %{"keys" => [client_jwk]} end,
        par_store: PARStore
      )

      direct = call(valid_params(%{"authorization_details" => authorization_details_json(details)}))

      jar =
        call(%{
          "client_id" => @client_id,
          "redirect_uri" => @redirect_uri,
          "request" => request
        })

      request_uri = "urn:ietf:params:oauth:request_uri:authorization-details-parity"

      :ok =
        PARStore.put(
          request_uri,
          valid_params(%{"authorization_details" => authorization_details_json(details)}),
          60
        )

      put_config(
        credential_configurations_supported: @credential_configurations_supported,
        client_jwks: fn _client -> %{"keys" => [client_jwk]} end,
        par_store: PARStore,
        require_pushed_authorization_requests: true
      )

      par = call(%{"client_id" => @client_id, "request_uri" => request_uri})

      for response <- [direct, jar, par] do
        assert response.status == 302
        record = TestStore.peek(location_query(response)["code"])
        assert record.data.claims["credential_configuration_ids"] == ["UniversityDegreeCredential"]

        assert record.data.claims["attesto_phoenix.credential_authorization_details_ids"] == [
                 "UniversityDegreeCredential"
               ]
      end
    end

    test "signed authorization_details takes precedence over unsigned outer details" do
      supported = %{
        "SignedCredential" => %{format: "dc+sd-jwt"},
        "OuterCredential" => %{format: "dc+sd-jwt"}
      }

      signed_details = [
        %{"type" => "openid_credential", "credential_configuration_id" => "SignedCredential"}
      ]

      outer_details = [
        %{"type" => "openid_credential", "credential_configuration_id" => "OuterCredential"}
      ]

      {request, client_jwk} = signed_request_object(%{"authorization_details" => signed_details})

      put_config(
        credential_configurations_supported: supported,
        client_jwks: fn _client -> %{"keys" => [client_jwk]} end
      )

      response =
        call(%{
          "client_id" => @client_id,
          "redirect_uri" => @redirect_uri,
          "request" => request,
          "authorization_details" => authorization_details_json(outer_details)
        })

      record = TestStore.peek(location_query(response)["code"])
      assert record.data.claims["credential_configuration_ids"] == ["SignedCredential"]

      assert record.data.claims["attesto_phoenix.credential_authorization_details_ids"] == [
               "SignedCredential"
             ]
    end

    test "malformed authorization_details is rejected before a code is issued" do
      for invalid <- [
            "{not json",
            authorization_details_json([]),
            authorization_details_json([%{"credential_configuration_id" => "UniversityDegreeCredential"}])
          ] do
        response = call(valid_params(%{"authorization_details" => invalid}))
        assert response.status == 302
        assert location_query(response)["error"] == "invalid_authorization_details"
        refute Map.has_key?(location_query(response), "code")
      end
    end

    test "RAR provenance remains separate from matching scope-based credential rights" do
      put_config(
        credential_configurations_supported: %{
          "Explicit" => %{format: "dc+sd-jwt", scope: "profile"},
          "ScopeOnly" => %{format: "dc+sd-jwt", scope: "profile"}
        }
      )

      details =
        authorization_details_json([
          %{"type" => "openid_credential", "credential_configuration_id" => "Explicit"}
        ])

      response = call(valid_params(%{"authorization_details" => details}))
      record = TestStore.peek(location_query(response)["code"])
      assert Enum.sort(record.data.claims["credential_configuration_ids"]) == ["Explicit", "ScopeOnly"]
      assert record.data.claims["attesto_phoenix.credential_authorization_details_ids"] == ["Explicit"]
    end

    test "an authorization_details entry naming an unconfigured credential id is dropped" do
      put_config(credential_configurations_supported: @credential_configurations_supported)

      details =
        authorization_details_json([
          %{
            "type" => "openid_credential",
            "credential_configuration_id" => "SomeUnofferedCredential"
          }
        ])

      conn = call(valid_params(%{"authorization_details" => details}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, "credential_configuration_ids")
    end

    test "authorization_details is ignored entirely when credential issuance is not configured" do
      # base_config/1 configures no :credential_configurations_supported.
      details =
        authorization_details_json([
          %{
            "type" => "openid_credential",
            "credential_configuration_id" => "UniversityDegreeCredential"
          }
        ])

      conn = call(valid_params(%{"authorization_details" => details}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, "credential_configuration_ids")
    end

    test "a request with no authorization_details is completely unaffected" do
      put_config(credential_configurations_supported: @credential_configurations_supported)

      conn = call(valid_params())
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, "credential_configuration_ids")
    end

    test "a non-openid_credential authorization_details entry is ignored" do
      put_config(credential_configurations_supported: @credential_configurations_supported)

      details =
        authorization_details_json([
          %{
            "type" => "payment_initiation",
            "credential_configuration_id" => "UniversityDegreeCredential"
          }
        ])

      conn = call(valid_params(%{"authorization_details" => details}))
      code = location_query(conn)["code"]

      record = TestStore.peek(code)
      refute Map.has_key?(record.data.claims, "credential_configuration_ids")
    end
  end

  # ── RFC 8252 native apps (BCP 212) ─────────────────────────────────────────

  describe "loopback interface redirection (RFC 8252 §7.3)" do
    defp native_params(redirect_uri, extra \\ %{}) do
      valid_params(Map.merge(%{"client_id" => @native_client_id, "redirect_uri" => redirect_uri}, extra))
    end

    # RFC 8252 §7.3 is a MUST, so marking the client native is the whole
    # decision - no `native_apps` configuration at all here.
    test "a native client's loopback redirect matches on any port" do
      conn = call(native_params("http://127.0.0.1:51823/cb"))

      assert conn.status == 302
      # The redirect goes to the ephemeral port the app actually bound, not the
      # registered one.
      assert location(conn) =~ "http://127.0.0.1:51823/cb"
      assert is_binary(location_query(conn)["code"])
    end

    test "the server-wide opt-out turns the same request into a direct error" do
      put_config(native_apps: [loopback_redirect: false])

      conn = call(native_params("http://127.0.0.1:51823/cb"))

      assert conn.status == 400
      assert conn.resp_body =~ "redirect_uri is not registered"
      # Non-redirectable: no Location header, so nothing is redirected to an
      # unvalidated URI.
      assert location(conn) == nil
    end

    test "a deployment that marks no client native sees exact matching" do
      put_config(client_native?: fn _client -> false end)

      conn = call(native_params("http://127.0.0.1:51823/cb"))

      assert conn.status == 400
      assert location(conn) == nil
    end

    test "the IPv6 loopback behaves identically" do
      conn = call(native_params("http://[::1]:51823/cb"))

      assert conn.status == 302
      assert location(conn) =~ "http://[::1]:51823/cb"
    end

    # RFC 8252 §8.3: the literal IP is required. Each of these pairs the
    # rejection with a positive control on the SAME configuration, so the test
    # distinguishes "refused because of this specific difference" from "refused
    # because the exception was not active at all".
    test "localhost is refused while the literal IP on the same port succeeds" do
      assert call(native_params("http://localhost:51823/cb")).status == 400
      assert call(native_params("http://localhost:51823/cb")) |> location() == nil

      assert call(native_params("http://127.0.0.1:51823/cb")).status == 302
    end

    test "a differing path is refused while the registered path on a varying port succeeds" do
      assert call(native_params("http://127.0.0.1:51823/other")).status == 400
      assert call(native_params("http://127.0.0.1:51823/other")) |> location() == nil

      assert call(native_params("http://127.0.0.1:51823/cb")).status == 302
    end

    test "a non-native client with the same registration gets no port flexibility" do
      put_config(
        client_redirect_uris: fn _client -> [@native_loopback_uri] end,
        client_native?: fn _client -> false end
      )

      conn = call(native_params("http://127.0.0.1:51823/cb"))

      assert conn.status == 400
      assert location(conn) == nil
    end

    test "an ordinary https client is unaffected by the exception" do
      assert call(valid_params()).status == 302

      conn = call(valid_params(%{"redirect_uri" => "https://client.example.com/other"}))
      assert conn.status == 400
    end
  end

  describe "PKCE for native apps (RFC 8252 §8.1)" do
    # The global flag is relaxed and the clients are classified confidential, so
    # the only thing that can still force PKCE here is being native.
    defp no_pkce_config(overrides \\ []) do
      put_config([require_pkce: false, client_public?: fn _client -> false end] ++ overrides)
    end

    test "a native client without code_challenge is rejected" do
      no_pkce_config()

      conn =
        call(
          Map.drop(native_params(@native_loopback_uri), [
            "code_challenge",
            "code_challenge_method"
          ])
        )

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      assert query["error_description"] =~ "code_challenge"
    end

    test "a native client using code_challenge_method=plain is rejected" do
      no_pkce_config()

      conn = call(native_params(@native_loopback_uri, %{"code_challenge_method" => "plain"}))

      assert conn.status == 302
      query = location_query(conn)
      assert query["error"] == "invalid_request"
      assert query["error_description"] =~ "plain"
    end

    test "a non-native client is unaffected by the native PKCE requirement" do
      no_pkce_config()

      conn = call(Map.drop(valid_params(), ["code_challenge", "code_challenge_method"]))

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end
  end

  describe "embedded user agents (RFC 8252 §8.12)" do
    @webview_user_agent "Mozilla/5.0 (Linux; Android 13; Pixel 7 Build/TQ3A; wv) AppleWebKit/537.36 " <>
                          "(KHTML, like Gecko) Version/4.0 Chrome/119.0.0.0 Mobile Safari/537.36"

    @browser_user_agent "Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 " <>
                          "(KHTML, like Gecko) Chrome/119.0.0.0 Mobile Safari/537.36"

    test "a webview request is served normally while the check is off (the default)" do
      conn = call(valid_params(), user_agent: @webview_user_agent)

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "a webview request is refused directly once the host opts in" do
      put_config(native_apps: [reject_embedded_user_agents: true])

      conn = call(valid_params(), user_agent: @webview_user_agent)

      assert conn.status == 400
      assert conn.resp_body =~ "embedded user agent"
      # Refused, not redirected: the flow must not continue inside the webview.
      assert location(conn) == nil
    end

    test "the system browser is served normally with the check on" do
      put_config(native_apps: [reject_embedded_user_agents: true])

      conn = call(valid_params(), user_agent: @browser_user_agent)

      assert conn.status == 302
      assert is_binary(location_query(conn)["code"])
    end

    test "the refusal happens before the client is resolved" do
      put_config(native_apps: [reject_embedded_user_agents: true])

      conn =
        call(valid_params(%{"client_id" => "no-such-client"}), user_agent: @webview_user_agent)

      assert conn.status == 400
      assert conn.resp_body =~ "embedded user agent"
    end
  end

  # ── Stub host callbacks ────────────────────────────────────────────────────

  # The authorization endpoint never mints a token, so the signing key is never
  # exercised here. `AttestoPhoenix.Config` only requires `:keystore` to be
  # present (non-nil); this minimal keystore satisfies that without any
  # committed key material.
  defmodule TestKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  defmodule NoRepo do
    @moduledoc false
  end

  def load_client(@client_id), do: {:ok, %{id: @client_id}}

  def load_client(@native_client_id), do: {:ok, %{id: @native_client_id, native?: true, public?: true}}

  def load_client(_), do: {:error, :not_found}

  def verify_secret(_, _), do: false

  def load_principal(_), do: {:error, :not_found}

  def client_id(%{id: id}), do: id

  def client_redirect_uris(%{id: @client_id}), do: [@redirect_uri]

  def client_redirect_uris(%{id: @native_client_id}), do: [@native_loopback_uri, @native_loopback_uri_v6]

  def client_redirect_uris(_), do: []

  def client_native?(client), do: Map.get(client, :native?, false)

  # The default stub establishes a fixed subject. It echoes the `auth_opts`
  # the controller threaded in (prompt/force_reauth/interactive/max_age) into
  # the test process so the prompt/max_age tests can assert the controller
  # passed the right directives, and bumps `auth_time` when a re-auth was asked
  # for (prompt=login or a max_age the existing auth_time would violate).
  @established_auth_time 1_700_000_000

  def authenticate(_conn, _request, auth_opts) do
    send(self(), {:auth_opts, auth_opts})

    auth_time =
      cond do
        # A `max_age` re-authentication happens now: the controller checks the
        # returned auth_time against `max_age` on the live clock.
        max_age_violated?(auth_opts.max_age) ->
          now = System.system_time(:second)
          send(self(), {:reauth_auth_time, now})
          now

        auth_opts.force_reauth ->
          System.system_time(:second)

        true ->
          @established_auth_time
      end

    {:authenticated,
     %{
       subject: "user-42",
       auth_time: auth_time,
       acr: "urn:mace:incommon:iap:silver",
       amr: ["pwd"]
     }}
  end

  # The existing authentication is at @established_auth_time; a `max_age` it is
  # older than requires a re-auth (OIDC Core §3.1.2.1).
  defp max_age_violated?(nil), do: false

  defp max_age_violated?(max_age) when is_integer(max_age),
    do: System.system_time(:second) - @established_auth_time > max_age

  # A host that ignores `auth_opts.max_age` and returns its old authentication.
  def authenticate_stale(_conn, _request, _auth_opts),
    do: {:authenticated, %{subject: "user-42", auth_time: @established_auth_time}}

  def authenticate_aged_30s(_conn, _request, _auth_opts),
    do: {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second) - 30}}

  def authenticate_without_auth_time(_conn, _request, _auth_opts), do: {:authenticated, %{subject: "user-42"}}

  # A host that parks the request and shows its login page, then authenticates
  # on the resume.
  def park_or_authenticate(conn, request, auth_opts) do
    send(self(), {:auth_opts, auth_opts})
    send(self(), {:auth_params, Interaction.request_params(conn)})

    if auth_opts.resumed do
      auth_time = Process.get(:resume_auth_time, System.system_time(:second))
      {:authenticated, %{subject: "user-42", auth_time: auth_time}}
    else
      {:ok, resume_id} = AttestoPhoenix.Interaction.park(conn, request)
      send(self(), {:parked, resume_id})
      {:halt, Plug.Conn.send_resp(conn, 200, "login")}
    end
  end

  def browser_binding(conn), do: conn |> Plug.Conn.get_req_header("x-browser") |> List.first()

  defmodule UnavailableParkStore do
    @moduledoc false
    def put(_key, _entry, _ttl), do: {:error, :unavailable}
    def take(_key), do: :error
    def fetch(_key), do: :error
  end

  def park_consent_once(conn, request, subject) do
    send(self(), {:consent_params, Interaction.request_params(conn)})

    if Process.get(:consent_parked) do
      {:consented, subject}
    else
      Process.put(:consent_parked, true)
      {:ok, resume_id} = Interaction.park(conn, request)
      send(self(), {:consent_parked, resume_id})
      {:halt, Plug.Conn.send_resp(conn, 200, "consent")}
    end
  end

  def consent(_conn, _request, subject), do: {:consented, subject}
end
