defmodule AttestoPhoenix.AuthorizationServer.PARTest do
  @moduledoc """
  Direct, data-level unit tests for the conn-free Pushed Authorization Request
  core (RFC 9126 / RFC 9449).

  These exercise `AttestoPhoenix.AuthorizationServer.PAR.store/2` against a
  `%Request{}` of plain data - no `Plug.Conn`, no controller. The focus is the
  contract the controller depends on: a freshly generated `request_uri`
  reference is returned with the configured lifetime, the authenticated
  `client_id` is stored (never a body value), client-authentication credentials
  are stripped, and the DPoP binding (RFC 9449 §4.2 / §4.3) is verified and
  stored - with a submitted `dpop_jkt` reconciled against the proof and multiple
  proofs rejected.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias AttestoPhoenix.AuthorizationServer.PAR
  alias AttestoPhoenix.AuthorizationServer.PAR.Request
  alias AttestoPhoenix.{ClientAuthentication, Config, OAuthError}

  @htu "https://issuer.example/oauth/par"
  @htm "POST"
  @client %{id: "confidential-1"}

  defmodule StubKeystore do
    @moduledoc false
  end

  defmodule StubRepo do
    @moduledoc false
  end

  # An in-process PAR store keyed per test, so `store/2` persists somewhere
  # inspectable without a global table.
  defmodule Store do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    def put(request_uri, params, ttl) do
      Process.put({:par, request_uri}, {params, ttl})
      :ok
    end

    @impl true
    def fetch(request_uri) do
      case Process.get({:par, request_uri}) do
        {params, _ttl} -> {:ok, params}
        nil -> :error
      end
    end

    def lookup(request_uri) do
      case Process.get({:par, request_uri}) do
        {params, ttl} -> {:ok, params, ttl}
        nil -> :error
      end
    end
  end

  # A PAR store whose `put/3` fails, to exercise the storage-failure path.
  defmodule FailingStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    def put(_request_uri, _params, _ttl), do: {:error, :boom}

    @impl true
    def fetch(_request_uri), do: :error
  end

  defmodule FullStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    def put(_request_uri, _params, _ttl), do: {:error, :capacity}

    @impl true
    def fetch(_request_uri), do: :error
  end

  defmodule OversizeStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @impl true
    def put(_request_uri, _params, _ttl), do: {:error, :record_too_large}

    @impl true
    def fetch(_request_uri), do: :error
  end

  defp required_fields do
    [
      issuer: "https://issuer.example",
      audience: "https://api.example.com",
      keystore: StubKeystore,
      repo: StubRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _client, _given -> false end,
      load_principal: fn _ -> {:error, :not_found} end
    ]
  end

  defp config(overrides \\ []) do
    required_fields()
    |> Keyword.merge(
      client_id: fn client -> Map.get(client, :id) end,
      # RFC 9126 §2.1 step 3: the PAR endpoint validates the pushed request as
      # the authorization endpoint would, so the client's registered redirect
      # URIs must be resolvable for the exact-match check (RFC 6749 §3.1.2.3).
      client_redirect_uris: fn _client -> ["https://client.example/cb"] end,
      par_store: Store,
      par_ttl: 45,
      replay_check: fn _key, _ttl -> :ok end
    )
    |> Keyword.merge(overrides)
    |> Config.new()
  end

  defp request(overrides) do
    fields =
      [
        client: @client,
        # The identifier the client authenticated as, exactly as the controller
        # carries it over from `ClientAuthentication.Result`.
        client_id: @client.id,
        params: %{},
        dpop_input: %{proofs: [], http_uri: @htu, http_method: @htm}
      ]
      |> Keyword.merge(overrides)

    struct!(Request, fields)
  end

  defp base_params do
    %{
      "client_id" => "confidential-1",
      "redirect_uri" => "https://client.example/cb",
      "response_type" => "code",
      "scope" => "openid profile",
      # PKCE is required (RFC 7636 / RFC 9700 §2.1.1); the PAR endpoint now
      # enforces it at push time, so a complete pushed request carries it.
      "code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      "code_challenge_method" => "S256"
    }
  end

  describe "signed pushes authenticated with private_key_jwt" do
    setup do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, public_key} = JOSE.JWK.to_public_map(key)

      config =
        config(
          load_client: fn client_id when client_id == @client.id -> {:ok, @client} end,
          client_auth_method: fn _client -> :private_key_jwt end,
          client_jwks: fn _client -> %{"keys" => [public_key]} end
        )

      now = System.system_time(:second)

      assertion =
        sign_par_jwt(key, %{
          "iss" => @client.id,
          "sub" => @client.id,
          "aud" => config.issuer,
          "iat" => now,
          "exp" => now + 60,
          "jti" => Attesto.Secret.generate(16)
        })

      params = %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => assertion
      }

      {:ok, config: config, key: key, params: params}
    end

    test "accepts a matching top-level client_id", %{config: config, key: key, params: params} do
      params = Map.put(params, "client_id", @client.id)

      assert {:ok, %{request_uri: uri}} = push_signed(config, key, params, @client.id)
      assert {:ok, %{"client_id" => "confidential-1"}, 45} = Store.lookup(uri)
    end

    test "accepts an omitted top-level client_id", %{config: config, key: key, params: params} do
      assert {:ok, %{request_uri: uri}} = push_signed(config, key, params, @client.id)
      assert {:ok, stored, 45} = Store.lookup(uri)
      assert stored["client_id"] == @client.id
      refute Map.has_key?(stored, "client_assertion")
    end

    test "rejects a mismatched top-level client_id", %{config: config, key: key, params: params} do
      params = Map.put(params, "client_id", "other-client")

      assert {:error, %OAuthError{error: :invalid_request}} = push_signed(config, key, params, @client.id)
    end

    test "rejects a mismatched signed client_id", %{config: config, key: key, params: params} do
      params = Map.put(params, "client_id", @client.id)

      assert {:error, %OAuthError{error: :invalid_request_object}} = push_signed(config, key, params, "other-client")
    end
  end

  defp push_signed(config, key, params, signed_client_id) do
    claims = Map.merge(base_params(), %{"iss" => @client.id, "aud" => config.issuer, "client_id" => signed_client_id})
    params = Map.put(params, "request", sign_par_jwt(key, claims))
    policy = ClientAuthentication.Policy.for_endpoint(config, :par)

    assert {:ok, %ClientAuthentication.Result{client_id: client_id, client: client, method: :private_key_jwt}} =
             ClientAuthentication.authenticate([], params, config, policy)

    PAR.store(config, request(client: client, client_id: client_id, params: params))
  end

  defp sign_par_jwt(key, claims) do
    {_, jwt} = key |> JOSE.JWT.sign(%{"alg" => "ES256"}, claims) |> JOSE.JWS.compact()
    jwt
  end

  # A valid DPoP proof (RFC 9449 §4.2) bound to @htu/@htm; the matching `jkt`
  # is returned for assertion.
  defp dpop_proof_and_jkt do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_, pub_map} = JOSE.JWK.to_public_map(jwk)

    payload = %{
      "htm" => @htm,
      "htu" => @htu,
      "iat" => System.system_time(:second),
      "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    }

    header = %{"alg" => "ES256", "typ" => "dpop+jwt", "jwk" => pub_map}
    {_, compact} = JOSE.JWS.compact(JOSE.JWT.sign(jwk, header, payload))
    {compact, Attesto.DPoP.compute_jkt(pub_map)}
  end

  describe "store/2 (RFC 9126 §2.2)" do
    test "returns a fresh request_uri reference and the configured lifetime" do
      config = config()

      assert {:ok, %{request_uri: request_uri, expires_in: 45}} =
               PAR.store(config, request(params: base_params()))

      assert String.starts_with?(request_uri, "urn:ietf:params:oauth:request_uri:")
      assert {:ok, _stored, 45} = Store.lookup(request_uri)
    end

    test "the request_uri reference is unique per call" do
      config = config()

      assert {:ok, %{request_uri: first}} = PAR.store(config, request(params: base_params()))
      assert {:ok, %{request_uri: second}} = PAR.store(config, request(params: base_params()))

      refute first == second
    end

    test "defaults the lifetime to 90 seconds when par_ttl is unset" do
      config = config(par_ttl: nil)

      assert {:ok, %{expires_in: 90}} = PAR.store(config, request(params: base_params()))
    end

    test "stores the authenticated client_id" do
      # RFC 6749 §2.3.1: the stored record carries the client_id resolved from
      # the authenticated client, never a caller-controlled value.
      config = config()

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, request(params: base_params()))
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["client_id"] == "confidential-1"
    end

    test "rejects a body client_id that disagrees with the authenticated client" do
      # Pushing a request in another client's name is refused outright rather
      # than silently rewritten: the stored record is later resolved at
      # /authorize AGAINST THE CLIENT NAMED IN IT, so an accepted mismatch would
      # have the authorization endpoint issue a code for the named client while
      # the redirect_uri was validated against the pusher's registered set.
      config = config()
      params = Map.put(base_params(), "client_id", "some-other-client")

      assert {:error, %OAuthError{error: :invalid_request, error_description: detail}} =
               PAR.store(config, request(params: params))

      assert detail =~ "does not match the authenticated client"
    end

    # RFC 9101: the request object's `iss` is verified against the client's
    # identifier. With no `:client_id` callback that identifier can only come
    # from what the client AUTHENTICATED as - reading it from the callback alone
    # leaves the expected issuer nil, which `Attesto.RequestObject` treats as
    # unverifiable, rejecting every signed request object such a deployment
    # pushes.
    test "verifies a signed request object when the host exposes no :client_id callback" do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, public_map} = JOSE.JWK.to_public_map(jwk)

      claims =
        base_params()
        |> Map.merge(%{"iss" => "confidential-1", "aud" => "https://issuer.example"})

      {_, request} =
        jwk
        |> JOSE.JWT.sign(%{"alg" => "ES256", "kid" => "par-key-1"}, claims)
        |> JOSE.JWS.compact()

      config =
        config(
          client_id: nil,
          client_jwks: fn _client -> %{"keys" => [Map.put(public_map, "kid", "par-key-1")]} end
        )

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, request(params: %{"request" => request}))
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["client_id"] == "confidential-1"
    end

    test "preserves signed authorization_details and ignores an unsigned outer value" do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, public_map} = JOSE.JWK.to_public_map(jwk)

      signed_details = [
        %{"type" => "openid_credential", "credential_configuration_id" => "SignedCredential"}
      ]

      outer_details = [
        %{"type" => "openid_credential", "credential_configuration_id" => "OuterCredential"}
      ]

      claims =
        base_params()
        |> Map.merge(%{
          "iss" => "confidential-1",
          "aud" => "https://issuer.example",
          "authorization_details" => signed_details
        })

      {_, signed_request} =
        jwk
        |> JOSE.JWT.sign(%{"alg" => "ES256", "kid" => "par-key-1"}, claims)
        |> JOSE.JWS.compact()

      config =
        config(client_jwks: fn _client -> %{"keys" => [Map.put(public_map, "kid", "par-key-1")]} end)

      params = %{
        "request" => signed_request,
        "authorization_details" => JSON.encode!(outer_details)
      }

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, request(params: params))
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["authorization_details"] == signed_details
      assert stored["request"] == signed_request
    end

    test "rejects malformed direct authorization_details with the RFC 9396 error" do
      params = Map.put(base_params(), "authorization_details", "[]")

      assert {:error, %OAuthError{error: :invalid_authorization_details}} =
               PAR.store(config(), request(params: params))
    end

    # A `client_id` smuggled inside a signed request object cannot reach the
    # store either. Two independent rules close it, so this pins both rather
    # than assuming `require_matching_client_id/2` is the one doing the work:
    # RFC 9101 requires the object's `client_id` to equal its `iss`, and the
    # object's `iss` is verified against the bound client identifier.
    test "cannot push another client's request via a signed request object" do
      jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {_, public_map} = JOSE.JWK.to_public_map(jwk)
      config = config(client_jwks: fn _client -> %{"keys" => [Map.put(public_map, "kid", "par-key-1")]} end)

      signed = fn claims ->
        {_, request} =
          jwk
          |> JOSE.JWT.sign(%{"alg" => "ES256", "kid" => "par-key-1"}, claims)
          |> JOSE.JWS.compact()

        request
      end

      # (a) client_id names the victim while iss stays honest: RFC 9101's
      #     iss == client_id rule rejects it.
      mismatched =
        signed.(
          Map.merge(base_params(), %{
            "iss" => "confidential-1",
            "aud" => "https://issuer.example",
            "client_id" => "victim-client"
          })
        )

      assert {:error, %OAuthError{error: :invalid_request_object}} =
               PAR.store(config, request(params: %{"request" => mismatched}))

      # (b) both iss and client_id name the victim, satisfying RFC 9101: the
      #     issuer no longer matches the bound client, so verification fails.
      impersonating =
        signed.(
          Map.merge(base_params(), %{
            "iss" => "victim-client",
            "aud" => "https://issuer.example",
            "client_id" => "victim-client"
          })
        )

      assert {:error, %OAuthError{error: :invalid_request_object}} =
               PAR.store(config, request(params: %{"request" => impersonating}))
    end

    test "refuses to store a request carrying no authenticated client_id" do
      # `@enforce_keys` admits an explicit nil; storing it would fall back to
      # the body's own client_id and reopen the binding hole.
      assert_raise ArgumentError, ~r/:client_id must be the authenticated client identifier/, fn ->
        PAR.store(config(), request(client_id: nil, params: base_params()))
      end
    end

    test "binds to the authenticated client_id when the host exposes no :client_id callback" do
      # With no `:client_id` callback the opaque client term yields no
      # identifier. The binding must then come from what the client
      # AUTHENTICATED as - falling back to the request body would let an
      # authenticated client push a request in another client's name.
      config = config(client_id: nil)
      params = Map.put(base_params(), "client_id", "victim-client")

      assert {:error, %OAuthError{error: :invalid_request}} = PAR.store(config, request(params: params))

      assert {:ok, %{request_uri: request_uri}} =
               PAR.store(config, request(params: Map.put(base_params(), "client_id", "confidential-1")))

      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["client_id"] == "confidential-1"
    end

    test "strips client-authentication credentials before storing" do
      config = config()

      params =
        base_params()
        |> Map.merge(%{
          "client_secret" => "s3cr3t",
          "client_assertion" => "header.body.sig",
          "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        })

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, request(params: params))
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      refute Map.has_key?(stored, "client_secret")
      refute Map.has_key?(stored, "client_assertion")
      refute Map.has_key?(stored, "client_assertion_type")
      assert stored["redirect_uri"] == "https://client.example/cb"
    end

    test "a storage failure surfaces as invalid_request without leaking detail" do
      config = config(par_store: FailingStore)

      log =
        capture_log(fn ->
          assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
                   PAR.store(config, request(params: base_params()))
        end)

      assert log =~ "AttestoPhoenix PAR store reported an error; pushed request was not stored"
      refute log =~ "boom"
    end

    test "a full bounded store returns a stable temporarily_unavailable error" do
      config = config(par_store: FullStore)

      log =
        capture_log(fn ->
          assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}} =
                   PAR.store(config, request(params: base_params()))
        end)

      assert log =~ "PAR store capacity is exhausted"
    end

    test "an oversized retained record is a controlled invalid_request" do
      config = config(par_store: OversizeStore)

      log =
        capture_log(fn ->
          assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
                   PAR.store(config, request(params: base_params()))
        end)

      assert log =~ "PAR store rejected an oversized record"
    end

    test "rejects a request_uri parameter at the PAR endpoint (RFC 9126 §2.1)" do
      # RFC 9126 §2.1 step 2 / FAPI2SPFinalPARRejectRequestUriInParAuthorizationFormParams:
      # a client may not push a reference to another reference. Checked on the
      # raw params, so it is not masked by a request object replacing the set.
      config = config()
      params = Map.put(base_params(), "request_uri", "urn:ietf:params:oauth:request_uri:nested")

      assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
               PAR.store(config, request(params: params))
    end
  end

  describe "DPoP binding (RFC 9449 §4.2 / §4.3)" do
    test "verifies a presented proof and stores its thumbprint as dpop_jkt" do
      {proof, jkt} = dpop_proof_and_jkt()
      config = config()
      req = request(params: base_params(), dpop_input: dpop_input(proofs: [proof]))

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, req)
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["dpop_jkt"] == jkt
    end

    test "honours a submitted dpop_jkt that matches the proof" do
      {proof, jkt} = dpop_proof_and_jkt()
      config = config()
      params = Map.put(base_params(), "dpop_jkt", jkt)
      req = request(params: params, dpop_input: dpop_input(proofs: [proof]))

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, req)
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["dpop_jkt"] == jkt
    end

    test "rejects a submitted dpop_jkt that mismatches the proof" do
      {proof, _jkt} = dpop_proof_and_jkt()
      {_other, other_jkt} = dpop_proof_and_jkt()
      config = config()
      params = Map.put(base_params(), "dpop_jkt", other_jkt)
      req = request(params: params, dpop_input: dpop_input(proofs: [proof]))

      assert {:error, %OAuthError{error: :invalid_dpop_proof, status: 400}} =
               PAR.store(config, req)
    end

    test "honours an explicit dpop_jkt without a proof (proof-of-possession deferred)" do
      {_proof, jkt} = dpop_proof_and_jkt()
      config = config()
      params = Map.put(base_params(), "dpop_jkt", jkt)
      req = request(params: params, dpop_input: dpop_input(proofs: []))

      assert {:ok, %{request_uri: request_uri}} = PAR.store(config, req)
      assert {:ok, stored, 45} = Store.lookup(request_uri)
      assert stored["dpop_jkt"] == jkt
    end

    test "stores no dpop_jkt when neither a proof nor a parameter is present" do
      config = config()

      assert {:ok, %{request_uri: request_uri}} =
               PAR.store(config, request(params: base_params()))

      assert {:ok, stored, 45} = Store.lookup(request_uri)
      refute Map.has_key?(stored, "dpop_jkt")
    end

    test "rejects a push bound by neither a proof nor dpop_jkt under the AS-wide DPoP requirement" do
      # draft-ietf-oauth-as-metadata-dpop-required-00 §3; RFC 9449 §10.1.
      config = config(dpop_bound_access_tokens_required: true)

      assert {:error, %OAuthError{error: :invalid_request, status: 400, error_description: description}} =
               PAR.store(config, request(params: base_params()))

      assert description =~ "DPoP binding required"
    end

    test "accepts a proof or a dpop_jkt alone under the AS-wide DPoP requirement" do
      {proof, jkt} = dpop_proof_and_jkt()
      config = config(dpop_bound_access_tokens_required: true)

      assert {:ok, %{request_uri: by_proof}} =
               PAR.store(config, request(params: base_params(), dpop_input: dpop_input(proofs: [proof])))

      assert {:ok, %{"dpop_jkt" => ^jkt}, 45} = Store.lookup(by_proof)

      params = Map.put(base_params(), "dpop_jkt", jkt)
      assert {:ok, %{request_uri: by_jkt}} = PAR.store(config, request(params: params))
      assert {:ok, %{"dpop_jkt" => ^jkt}, 45} = Store.lookup(by_jkt)
    end

    test "rejects a malformed proof with invalid_dpop_proof" do
      config = config()
      req = request(params: base_params(), dpop_input: dpop_input(proofs: ["not-a-jwt"]))

      assert {:error, %OAuthError{error: :invalid_dpop_proof, status: 400}} =
               PAR.store(config, req)
    end

    test "rejects more than one presented DPoP proof (RFC 9449 §4.1)" do
      {proof, _jkt} = dpop_proof_and_jkt()
      config = config()
      req = request(params: base_params(), dpop_input: dpop_input(proofs: [proof, proof]))

      assert {:error, %OAuthError{error: :invalid_dpop_proof, status: 400}} =
               PAR.store(config, req)
    end
  end

  describe "authorization-request validation (RFC 9126 §2.1 step 3)" do
    test "rejects a pushed request whose redirect_uri is not registered" do
      config = config()
      params = Map.put(base_params(), "redirect_uri", "https://attacker.example/cb")

      assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
               PAR.store(config, request(params: params))
    end

    test "rejects a pushed request missing PKCE (RFC 7636 / RFC 9700 §2.1.1)" do
      config = config()

      params =
        base_params() |> Map.drop(["code_challenge", "code_challenge_method"])

      assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
               PAR.store(config, request(params: params))
    end

    test "rejects a pushed request with an unsupported response_type" do
      config = config()
      params = Map.put(base_params(), "response_type", "token")

      assert {:error, %OAuthError{error: :unsupported_response_type, status: 400}} =
               PAR.store(config, request(params: params))
    end

    test "the validation is not deferred: an invalid request never reaches the store" do
      config = config()
      params = Map.put(base_params(), "redirect_uri", "https://attacker.example/cb")

      assert {:error, %OAuthError{}} = PAR.store(config, request(params: params))
      # No request_uri was minted, so nothing could have been persisted.
      assert Store.lookup("urn:ietf:params:oauth:request_uri:anything") == :error
    end
  end

  defp dpop_input(overrides) do
    Map.merge(%{proofs: [], http_uri: @htu, http_method: @htm}, Map.new(overrides))
  end
end
