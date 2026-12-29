defmodule AttestoPhoenix.Controller.TokenControllerTest do
  @moduledoc """
  Tests for the OAuth 2.0 token endpoint (RFC 6749 §3.2).

  These exercise the controller-owned protocol framing: client authentication
  (RFC 6749 §2.3), grant-type validation (RFC 6749 §4), no-store cache headers
  (RFC 7234 §5.2), and RFC 6749 §5.2 error rendering. Cryptographic grant
  state (code redemption, refresh rotation, token minting) belongs to the
  `Attesto` core and is covered by that library's own suite; here those paths
  are reached only far enough to confirm the controller dispatches and frames
  them correctly.

  Host policy is supplied as a real `%AttestoPhoenix.Config{}` resolved from
  the application environment, exactly as a deployment supplies it, so no live
  datastore is required for the default suite. The encrypted refresh-retry case
  is tagged `:ecto` and runs against the test repository.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog
  import Plug.Conn
  import Plug.Test, only: []

  alias Attesto.CodeStore.ETS
  alias Attesto.DPoP.ReplayCache
  alias AttestoPhoenix.ClientIdMetadata.FlowControl
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.CredentialController
  alias AttestoPhoenix.Controller.TokenController
  alias AttestoPhoenix.Schema.Authorization
  alias AttestoPhoenix.Schema.RefreshToken
  alias AttestoPhoenix.Store.EctoCodeStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias Ecto.Adapters.SQL.Sandbox
  alias Plug.Conn.Unfetched

  @endpoint_path "/oauth/token"
  @form_content_type "application/x-www-form-urlencoded"
  @json_content_type "application/json"

  # PKCE (RFC 7636) verifier/challenge pair: challenge = b64url(sha256(verifier)).
  @code_verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @code_challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  @redirect_uri "https://client.example/cb"
  @authorization_grant_id_claim "https://api.example.com/claims/oauth_grant_id"

  # A throwaway RSA keypair generated once for this test module. Used by the
  # paths that actually mint a token (public-client success, mTLS binding,
  # initial refresh issuance), where a real signing key is required. Stashed
  # in the application env so the inline keystore can read it without any
  # committed key material.
  @signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

  # An inline `Attesto.Keystore` that publishes the module's throwaway key.
  defmodule Keystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem do
      :attesto_phoenix
      |> Application.fetch_env!(__MODULE__)
      |> Keyword.fetch!(:signing_pem)
    end

    @impl true
    def verification_pems, do: [signing_pem()]
  end

  defmodule ExternalAccessTokenSigner do
    @moduledoc false
    @behaviour Attesto.Keystore
    @behaviour Attesto.Signer

    @impl true
    def signing_jwk, do: Keystore.signing_pem() |> Attesto.Key.jwk() |> JOSE.JWK.to_public()

    @impl true
    def verification_jwks, do: [signing_jwk()]

    @impl true
    def sign(input, "RS256") do
      {_, private_key} = Keystore.signing_pem() |> Attesto.Key.jwk() |> JOSE.JWK.to_key()
      signature = :public_key.sign(input, :sha256, private_key)
      send(self(), {:signed_access_token, input, signature})
      {:ok, signature}
    end
  end

  # A logout session store that forwards each recorded entry to the test
  # process, so a test can assert exactly what the token endpoint recorded at
  # ID-Token mint (Back-Channel Logout 1.0 §2 / Front-Channel Logout 1.0 §3).
  defmodule RecordingLogoutStore do
    @moduledoc false
    @behaviour Attesto.LogoutSessionStore

    @impl true
    def record(entry) do
      if pid = Application.get_env(:attesto_phoenix, :test_logout_record_pid) do
        send(pid, {:logout_recorded, entry})
      end

      :ok
    end

    @impl true
    def targets(_criteria), do: []

    @impl true
    def delete(_criteria), do: :ok

    @impl true
    def take_targets(_criteria), do: []

    @impl true
    def lease_targets(_criteria, _lease_id, _now, _lease_expires_at), do: []

    @impl true
    def acknowledge_targets(_lease_id, _delivery_ids), do: :ok

    @impl true
    def release_targets(_lease_id, _delivery_ids), do: :ok
  end

  defmodule RefusingLogoutStore do
    @moduledoc false
    @behaviour Attesto.LogoutSessionStore

    @impl true
    def record(_entry), do: :error

    @impl true
    def targets(_criteria), do: []

    @impl true
    def delete(_criteria), do: :ok

    @impl true
    def take_targets(_criteria), do: []

    @impl true
    def lease_targets(_criteria, _lease_id, _now, _lease_expires_at), do: []

    @impl true
    def acknowledge_targets(_lease_id, _delivery_ids), do: :ok

    @impl true
    def release_targets(_lease_id, _delivery_ids), do: :ok
  end

  # Attesto 2.x returns :temporarily_unavailable only when the atomic refresh
  # transaction is known to have rolled back. This fake keeps the parent
  # readable and forces that operational result for the controller regression.
  defmodule TemporarilyUnavailableRefreshStore do
    @moduledoc false
    @behaviour Attesto.RefreshStore

    @token "controller-refresh-token-for-temporary-failure"

    def token, do: @token

    @impl true
    def insert(_record), do: :ok

    @impl true
    def get(token_hash) do
      if token_hash == Attesto.Secret.hash(@token) do
        {:ok,
         %{
           token_hash: token_hash,
           family_id: "controller-temporary-failure-family",
           generation: 0,
           data: %{
             subject: "oc_sub-1",
             scope: ["read"],
             resource: [],
             client_id: "confidential-1",
             dpop_jkt: nil,
             acr: nil,
             auth_time: nil,
             # The fake row uses the same issuer binding as a persisted core refresh context.
             claims: %{"urn:attesto:refresh-token:issuer" => "https://issuer.example"}
           },
           expires_at: System.system_time(:second) + 600,
           consumed: false,
           consumed_at: nil,
           successor: nil
         }}
      else
        :error
      end
    end

    def consume(_token_hash, _opts), do: :error

    def remember_successor(_token_hash, _successor, _opts), do: :error

    @impl true
    def revoke_family(_family_id), do: :ok

    @impl true
    def rotate(_parent_hash, _child, _successor, _opts), do: {:error, :invalid_rotation}
  end

  # A reuse-tracking `Attesto.CodeStore` (OAuth 2.0 Security BCP §4.13). Unlike
  # the bundled `Attesto.CodeStore.ETS`, it implements the OPTIONAL
  # reuse-tracking pair: `take/1` returns `{:error, :consumed, meta}` for a code
  # that was already successfully redeemed, and `mark_consumed/2` records the
  # `family_id`/`subject` of that first redemption. This is what lets the token
  # controller's reuse branch fire and revoke the descendant family. State lives
  # in two ETS tables keyed by code hash: live codes and consumed-markers.
  defmodule ReuseCodeStore do
    use Attesto.Test.CodeStoreAgent
  end

  # Reuse-tracking store deliberately lacking Phoenix's optional code-hash JTI
  # callbacks. Core's consumed-code contract remains usable; only access-token
  # indexing is unavailable.
  defmodule LegacyReuseCodeStore do
    for {name, arity} <- Attesto.CodeStore.behaviour_info(:callbacks), name != :record_access_token_for_code do
      args = Macro.generate_arguments(arity, __MODULE__)
      defdelegate unquote(name)(unquote_splicing(args)), to: ReuseCodeStore
    end
  end

  # A refresh store probe for no-refresh replay tests. If the consumed
  # authorization row accidentally retains its provenance family, the replay
  # path would call this callback with the wrong identifier.
  defmodule RecordingRevokeStore do
    @moduledoc false

    def revoke_family(family_id) do
      send(Application.fetch_env!(:attesto_phoenix, :test_revoke_family_pid), {:revoke_family, family_id})
      :ok
    end
  end

  # One principal kind so `Attesto.Token.mint/3` has a kind to issue under.
  @client_kind Attesto.PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])

  # Opaque client values; only the configured callbacks interpret them. A
  # client carrying `public?: true` is a public client (RFC 6749 §2.1): it
  # authenticates without a secret and leans on PKCE.
  @public_client %{id: "public-1", public?: true}
  @confidential_client %{id: "confidential-1", secret: "s3cr3t"}

  # The grants this host registers its clients for (`:client_grant_types`).
  @registered_grants [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "urn:openid:params:grant-type:ciba"
  ]

  setup context do
    Application.put_env(:attesto_phoenix, __MODULE__.Keystore, signing_pem: @signing_pem)
    on_exit(fn -> Application.delete_env(:attesto_phoenix, __MODULE__.Keystore) end)

    if context[:ecto] do
      owner = Sandbox.start_owner!(AttestoPhoenix.TestRepo, shared: true)
      on_exit(fn -> Sandbox.stop_owner(owner) end)
    end

    # The CIMD cache outlives the process that created it, so a document cached
    # by an earlier case would otherwise be served here — and the CIMD cases
    # script a FRESH signing key per run, so a stale document fails
    # authentication rather than obviously misbehaving. Start each case cold.
    AttestoPhoenix.ClientIdMetadata.Cache.ETS.delete_all()

    clients =
      Map.new([@public_client, @confidential_client], &{&1.id, &1})

    # The Ecto cases use the shared sandbox repo. Keep the non-Ecto cases on
    # this module's package-repo fixture so the default suite remains free of
    # a database dependency.
    repo = if context[:ecto], do: AttestoPhoenix.TestRepo, else: __MODULE__.Repo
    registered_auth_method = context[:registered_auth_method] || :client_secret_post

    base = [
      issuer: "https://issuer.example",
      # Derived into the protocol `Attesto.Config` by the minting paths; the
      # core requires a non-empty audience, so the token-minting tests need it.
      audience: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      repo: repo,
      # RFC 6749 §2.3: lookup carries existence and the revocation gate. A
      # `revoked-1` lookup reports `{:error, :revoked}`.
      load_client: fn
        "revoked-1" -> {:error, :revoked}
        id -> client_lookup(clients, id)
      end,
      # RFC 6749 §2.3.1: constant-time secret check.
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn
        %{secret: s}, given -> s == given
        _no_secret, _given -> false
      end,
      # RFC 6749 §2.1: the public/confidential discriminator. Only a client
      # flagged `public?: true` may authenticate without a secret.
      client_public?: fn client -> Map.get(client, :public?, false) end,
      # The fixture declares its registration independently of request data.
      # Individual tests explicitly select a different registered method.
      client_auth_method: fn
        %{public?: true} -> :none
        _client -> registered_auth_method
      end,
      client_grant_types: fn _client -> @registered_grants end,
      # RFC 6749 §3.3: grant exactly what was requested (the tests don't
      # exercise scope policy, only that the granted scope round-trips).
      authorize_scope: fn _client, requested -> {:ok, requested} end,
      load_principal: fn _ -> {:error, :not_found} end,
      # The endpoint is exercised over plain Plug.Test conns, so disable the
      # transport requirement for these protocol-framing tests.
      require_https: false,
      replay_check: fn _key, _ttl -> :ok end
    ]

    put_config(base)
    :ok
  end

  describe "error diagnostics (DX)" do
    test "logs the denial code + description at debug so an opaque 400 is diagnosable" do
      log =
        capture_log([level: :debug], fn ->
          conn =
            post_token(%{"grant_type" => "client_credentials", "client_id" => "does-not-exist", "client_secret" => "x"})

          assert conn.status == 400
        end)

      assert log =~ "token endpoint denied"
      assert log =~ "invalid_client"
    end

    test "echoes an unsupported grant_type only within the error_description charset" do
      log =
        capture_log([level: :debug], fn ->
          conn = post_token(%{"grant_type" => "x\n12:00:00.000 [error] forged line", "client_id" => "public-1"})

          assert body(conn) == %{
                   "error" => "unsupported_grant_type",
                   "error_description" => "unsupported grant_type"
                 }
        end)

      refute log =~ "forged line"

      conn = post_token(%{"grant_type" => "urn:example:unknown", "client_id" => "public-1"})
      assert body(conn)["error_description"] == "unsupported grant_type: urn:example:unknown"
    end
  end

  if Code.ensure_loaded?(Attesto.RefreshStore.ETS) and function_exported?(Attesto.RefreshStore.ETS, :rotate, 4) do
    describe "temporarily unavailable refresh rotation" do
      test "renders OAuth 503, emits the matching denial, and logs no store reason" do
        capture_events()

        put_config(
          refresh_store: TemporarilyUnavailableRefreshStore,
          refresh_token_rotation_grace_seconds: 0
        )

        log =
          capture_log(fn ->
            conn =
              post_token(%{
                "grant_type" => "refresh_token",
                "client_id" => "confidential-1",
                "client_secret" => "s3cr3t",
                "refresh_token" => TemporarilyUnavailableRefreshStore.token()
              })

            assert conn.status == 503
            assert body(conn)["error"] == "temporarily_unavailable"
            assert body(conn)["error_description"] == "temporarily unavailable"
            assert get_resp_header(conn, "cache-control") == ["no-store"]
            assert get_resp_header(conn, "pragma") == ["no-cache"]
          end)

        assert_receive {:event,
                        %AttestoPhoenix.Event{
                          name: :token_denied,
                          result: "temporarily_unavailable",
                          metadata: %{error: "temporarily_unavailable", http_status: 503}
                        }}

        assert log =~ "refresh token rotation temporarily unavailable; retry the request"
        refute log =~ "invalid_rotation"
        refute log =~ TemporarilyUnavailableRefreshStore.token()

        assert {:ok, %{consumed: false}} =
                 TemporarilyUnavailableRefreshStore.get(Attesto.Secret.hash(TemporarilyUnavailableRefreshStore.token()))
      end
    end
  end

  describe "client authentication (RFC 6749 §2.3)" do
    test "rejects a request with no client credentials" do
      conn = post_token(%{"grant_type" => "client_credentials"})

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert www_authenticate(conn) == []
    end

    test "rejects an unknown client without revealing its absence" do
      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "does-not-exist",
          "client_secret" => "whatever"
        })

      assert conn.status == 400
      # RFC 6749 §2.3 / OWASP: identical message to the wrong-secret path.
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
    end

    test "rejects a wrong client_secret_post secret as 400 without a challenge" do
      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "wrong"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
      assert www_authenticate(conn) == []
    end

    @tag registered_auth_method: :client_secret_basic
    test "rejects a wrong Basic secret as 401 with a Basic challenge" do
      credentials = Base.encode64("confidential-1:wrong")

      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "client_credentials"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(%{"grant_type" => "client_credentials"})

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
      assert www_authenticate(conn) == [~s(Basic realm="OAuth")]
    end

    test "rejects a revoked client (RFC 7009)" do
      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "revoked-1",
          "client_secret" => "anything"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      # Same generic message as unknown/wrong-secret: no existence oracle.
      assert body(conn)["error_description"] == "client authentication failed"
    end

    @tag registered_auth_method: :client_secret_basic
    test "accepts HTTP Basic credentials (RFC 6749 §2.3.1)" do
      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "unsupported"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(%{"grant_type" => "unsupported"})

      # Authentication succeeded; only the grant type is rejected downstream.
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :client_secret_basic
    test "url-decodes Basic credentials per application/x-www-form-urlencoded" do
      clients = %{"sp ace" => %{id: "sp ace", secret: "p:w"}}

      put_config(
        load_client: fn id -> client_lookup(clients, id) end,
        verify_dummy_client_secret: fn _secret -> false end,
        verify_client_secret: fn
          %{secret: s}, given -> s == given
          _no_secret, _given -> false
        end
      )

      credentials = Base.encode64("sp%20ace:p%3Aw")

      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "unsupported"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(%{"grant_type" => "unsupported"})

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :client_secret_basic
    test "accepts a redundant body client_id matching the Basic credentials (RFC 6749 §2.3.1)" do
      # A bare body `client_id` is identification (RFC 6749 §2.3.1), not a
      # second authentication method. When it matches the Basic userid the
      # request is internally consistent and authenticates via the Basic
      # secret; only the unsupported grant type is rejected downstream.
      credentials = Base.encode64("confidential-1:s3cr3t")
      params = %{"grant_type" => "unsupported", "client_id" => "confidential-1"}

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(params)

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :client_secret_basic
    test "rejects a body client_id that conflicts with the Basic credentials (RFC 6749 §2.3.1)" do
      # A body `client_id` that disagrees with the authoritative Basic userid
      # is an internally inconsistent request and is rejected before any
      # secret verification.
      credentials = Base.encode64("confidential-1:s3cr3t")
      params = %{"grant_type" => "client_credentials", "client_id" => "someone-else"}

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(params)

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
    end

    @tag registered_auth_method: :client_secret_basic
    test "rejects two credentials presented by both Basic and body (RFC 6749 §2.3)" do
      # A body `client_secret` alongside Basic is genuine double authentication
      # (two credentials), which RFC 6749 §2.3 forbids.
      credentials = Base.encode64("confidential-1:s3cr3t")

      params = %{
        "grant_type" => "client_credentials",
        "client_id" => "confidential-1",
        "client_secret" => "s3cr3t"
      }

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(params)

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
    end

    @tag registered_auth_method: :private_key_jwt
    test "accepts private_key_jwt client authentication" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      assertion = client_assertion(client_key, "confidential-1")

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      # Authentication succeeded; only the grant type is rejected downstream.
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :private_key_jwt
    test "accepts a 2048-bit RSA RS256 assertion under an explicit non-FAPI policy" do
      client_key = JOSE.JWK.generate_key({:rsa, 2048})
      client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "RS256"})]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        client_auth_signing_algs: ["RS256"],
        client_auth_enforce_fapi_alg_policy: false
      )

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "RS256")
        })

      # Authentication succeeded; only the intentionally unsupported grant is
      # rejected downstream.
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :private_key_jwt
    test "the default FAPI-tight policy rejects a 2048-bit RSA RS256 assertion" do
      client_key = JOSE.JWK.generate_key({:rsa, 2048})
      client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "RS256"})]}

      # Leaving both policy keys unset exercises Config.new/1's FAPI-tight
      # defaults: RS256 is not in the accepted FAPI signing set.
      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "RS256")
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :attest_jwt_client_auth
    test "accepts Client Attestation JWT + PoP headers as attest_jwt_client_auth" do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(trusted_wallet_provider_jwks: %{"keys" => [public_jwk(wallet_provider_key)]})

      {attestation, pop} =
        wallet_attestation_pair(wallet_provider_key, instance_key, "confidential-1")

      params = %{"grant_type" => "unsupported"}

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> put_req_header("oauth-client-attestation", attestation)
        |> put_req_header("oauth-client-attestation-pop", pop)
        |> TokenController.create(params)

      # Authentication succeeded; only the intentionally unsupported grant is
      # rejected downstream. The conn-free test asserts the resolved client_id.
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects a private_key_jwt assertion signed with an alg outside :client_auth_signing_algs" do
      # The ES256 assertion authenticates by default, but configuring
      # :client_auth_signing_algs to a set that excludes ES256 must reject it -
      # proving the config value is threaded into ClientAssertion.verify.
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        client_auth_signing_algs: ["EdDSA"]
      )

      assertion = client_assertion(client_key, "confidential-1")

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "default private_key_jwt policy rejects a weak PS256 key" do
      client_key = JOSE.JWK.generate_key({:rsa, 1024})
      client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "PS256"})]}
      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "PS256")
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "a narrowed FAPI client-auth policy retains the weak-RSA gate" do
      client_key = JOSE.JWK.generate_key({:rsa, 1024})
      client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "PS256"})]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        client_auth_signing_algs: ["PS256"],
        client_auth_enforce_fapi_alg_policy: true
      )

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "PS256")
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "an explicit non-FAPI client-auth policy rejects a weak PS256 key" do
      client_key = JOSE.JWK.generate_key({:rsa, 1024})
      client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "PS256"})]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        client_auth_signing_algs: ["PS256"]
      )

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "PS256")
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "accepts private_key_jwt assertion audience set to issuer" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      assertion =
        client_assertion(client_key, "confidential-1", %{"aud" => "https://issuer.example"})

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :private_key_jwt
    test "the default rejects a token endpoint private_key_jwt audience (CVE-2025-27370)" do
      # RFC 10070 §4 requires the authorization server issuer identifier; the
      # endpoint URL is the value an audience-injection attacker republishes.
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      assertion =
        client_assertion(client_key, "confidential-1", %{
          "aud" => "https://issuer.example/oauth/token"
        })

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects array aud values in private_key_jwt assertions (single issuer, single endpoint, and multi-member)" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      for aud <- [
            ["https://issuer.example"],
            ["https://issuer.example/oauth/token"],
            ["https://issuer.example", "https://issuer.example/oauth/token"]
          ] do
        assertion = client_assertion(client_key, "confidential-1", %{"aud" => aud})

        conn =
          post_token(%{
            "grant_type" => "unsupported",
            "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
            "client_assertion" => assertion
          })

        assert body(conn)["error"] == "invalid_client"
      end
    end

    @tag registered_auth_method: :private_key_jwt
    test "an explicit endpoint-audience opt-in accepts the token endpoint URL and reports it" do
      # A legacy deployment can retain endpoint audiences through explicit policy.
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        client_assertion_audiences: fn config -> [config.issuer, Config.token_endpoint_url(config)] end
      )

      handler_id = {__MODULE__, :legacy_assertion_audience, make_ref()}
      test_pid = self()

      :ok =
        :telemetry.attach(
          handler_id,
          [:attesto_phoenix, :client_authentication, :legacy_assertion_audience],
          fn _event, measurements, metadata, _config ->
            send(test_pid, {:legacy_audience, measurements, metadata})
          end,
          nil
        )

      on_exit(fn -> :telemetry.detach(handler_id) end)

      assertion =
        client_assertion(client_key, "confidential-1", %{
          "aud" => "https://issuer.example/oauth/token"
        })

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "unsupported_grant_type"
      assert_received {:legacy_audience, %{count: 1}, %{method: :private_key_jwt}}
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects private_key_jwt assertion audience that is neither the issuer nor the endpoint" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      assertion =
        client_assertion(client_key, "confidential-1", %{"aud" => "https://other.example"})

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects replayed private_key_jwt assertions" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        replay_check: replay_once()
      )

      assertion = client_assertion(client_key, "confidential-1")

      params = %{
        "grant_type" => "unsupported",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => assertion
      }

      first = post_token(params)
      assert body(first)["error"] == "unsupported_grant_type"

      second = post_token(params)
      assert second.status == 400
      assert body(second)["error"] == "invalid_client"
      assert body(second)["error_description"] == "client authentication failed"
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects client_secret_basic when configured for private_key_jwt only" do
      put_config(token_endpoint_auth_methods_supported: ["private_key_jwt"])

      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "client_credentials"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic " <> credentials)
        |> TokenController.create(%{"grant_type" => "client_credentials"})

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_client"
      assert www_authenticate(conn) == [~s(Basic realm="OAuth")]
    end

    @tag registered_auth_method: :private_key_jwt
    test "allows private_key_jwt when configured for private_key_jwt only" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(
        token_endpoint_auth_methods_supported: ["private_key_jwt"],
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end
      )

      assertion = client_assertion(client_key, "confidential-1")

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    @tag registered_auth_method: :private_key_jwt
    test "rejects private_key_jwt with a mismatched trusted client key" do
      assertion = client_assertion(JOSE.JWK.generate_key({:ec, "P-256"}), "confidential-1")
      other_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(other_key)]} end)

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => assertion
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
    end

    @tag registered_auth_method: :client_secret_basic
    test "rejects a malformed Basic header" do
      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "client_credentials"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Basic not-base64!!")
        |> TokenController.create(%{"grant_type" => "client_credentials"})

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_client"
      assert www_authenticate(conn) == [~s(Basic realm="OAuth")]
    end

    test "rejects an unsupported authorization scheme with a matching challenge" do
      conn =
        :post
        |> conn(@endpoint_path, %{"grant_type" => "client_credentials"})
        |> put_token_content_type()
        |> put_req_header("authorization", "Bearer abc")
        |> TokenController.create(%{"grant_type" => "client_credentials"})

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_client"
      assert www_authenticate(conn) == [~s(Bearer realm="OAuth")]
    end
  end

  describe "RFC 8705 section 2 token-endpoint authentication" do
    @tag registered_auth_method: :tls_client_auth
    test "authenticates tls_client_auth end to end through a trusted TLS terminator" do
      enable_minting()
      der = mtls_auth_cert_der()
      mtls_client = %{id: "mtls-client-1"}

      put_config(
        load_client: fn
          "mtls-client-1" -> {:ok, mtls_client}
          _other -> {:error, :not_found}
        end,
        token_endpoint_auth_methods_supported: ["tls_client_auth"],
        client_mtls_metadata: fn ^mtls_client ->
          %{
            "token_endpoint_auth_method" => "tls_client_auth",
            "tls_client_auth_san_dns" => "client.example.com"
          }
        end,
        trusted_proxies: [:loopback],
        forwarded_cert_der: fn conn ->
          case get_req_header(conn, "x-forwarded-client-cert-der") do
            [encoded] -> Base.decode64!(encoded)
            _other -> nil
          end
        end,
        client_certificate_chain_validated?: fn _conn, presented -> presented == der end
      )

      params = %{
        "grant_type" => "client_credentials",
        "client_id" => "mtls-client-1",
        "scope" => "read"
      }

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> put_req_header("x-forwarded-client-cert-der", Base.encode64(der))
        |> TokenController.create(params)

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      assert body(conn)["token_type"] == "Bearer"
    end
  end

  describe "grant-type validation (RFC 6749 §4)" do
    test "rejects a missing grant_type" do
      conn = post_token(%{"client_id" => "confidential-1", "client_secret" => "s3cr3t"})

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] == "missing grant_type"
    end

    test "rejects an unsupported grant_type (RFC 6749 §5.2)" do
      conn =
        post_token(%{
          "grant_type" => "password",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "authorization_code with a missing code_verifier fails as invalid_grant (RFC 7636 §4.6)" do
      # PKCE enforcement is challenge-based in AuthorizationCode.redeem/4, not a
      # request short-circuit: a verifier missing against a challenge-bound code
      # (and an unknown code) both collapse to invalid_grant, never
      # invalid_request - matching the FAPI ensure-pkce-code-verifier-required
      # test (it expects invalid_grant).
      put_config(code_store: ensure_started(ETS))

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => "public-1",
          "code" => "abc",
          "redirect_uri" => "https://client.example/cb"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_grant"
    end

    test "confidential authorization_code may omit code_verifier when host relaxes PKCE" do
      enable_minting()
      code_store = start_unbound_confidential_code_store("oc_sub-1", ["openid"])
      put_config(code_store: code_store, require_pkce: false)

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "code" => Process.get(:auth_code),
          "redirect_uri" => @redirect_uri
        })

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      assert is_binary(body(conn)["id_token"])
    end

    test "refresh_token grant without a token is rejected" do
      conn =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] =~ "refresh_token"
    end

    test "rejects grants not registered for the authenticated client" do
      put_config(client_grant_types: fn %{id: "confidential-1"} -> ["authorization_code"] end)

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "unsupported_grant_type"
    end
  end

  describe "query-string credential hardening" do
    test "rejects every token protocol parameter in the query before client authentication" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for query parameters") end)

      params = client_credentials_params()

      for key <- ~w(grant_type client_id client_secret scope code redirect_uri refresh_token resource client_assertion) do
        conn = post_token_with_query("#{key}=from-query", params)

        assert conn.status == 400
        assert body(conn)["error"] == "invalid_request"

        assert body(conn)["error_description"] ==
                 "request parameters must be sent in the request body, not the query string"
      end
    end

    test "accepts client_credentials fields in the request body" do
      enable_minting()

      conn = post_token(client_credentials_params())

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      assert body(conn)["token_type"] == "Bearer"
      assert body(conn)["scope"] == "read"
    end

    test "compact access tokens use token68 with a host-provided signer and claims" do
      enable_minting()
      custom_value = "host claim with spaces and punctuation /?"

      put_config(
        access_token_keystore: ExternalAccessTokenSigner,
        build_principal: fn _client, subject, scope ->
          %{kind: "client", sub: ensure_sub(subject), scopes: scope, claims: %{"label" => custom_value}}
        end
      )

      conn = post_token(client_credentials_params())

      assert conn.status == 200, conn.resp_body
      token = body(conn)["access_token"]
      assert token =~ ~r{\A[A-Za-z0-9._~+/-]+=*\z}
      assert_receive {:signed_access_token, input, signature}
      assert token == input <> "." <> Base.url_encode64(signature, padding: false)
      assert peek_claims(token)["label"] == custom_value
    end

    test "the authenticated request id becomes client_id without a host callback or builder claim" do
      put_config(
        principal_kinds: [@client_kind],
        build_principal: fn _client, subject, scope ->
          %{kind: "client", sub: ensure_sub(subject), scopes: scope, claims: %{}}
        end,
        client_id: nil
      )

      conn = post_token(client_credentials_params())

      assert conn.status == 200
      assert peek_claims(body(conn)["access_token"])["client_id"] == "confidential-1"
    end
  end

  describe "content-type enforcement" do
    test "rejects multipart token requests before client authentication" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for unsupported Content-Type") end)

      conn = post_token_with_content_type(client_credentials_params(), "multipart/form-data; boundary=abc")

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] == "unsupported token request Content-Type: multipart/form-data"
    end

    test "rejects text/plain token requests before client authentication" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for unsupported Content-Type") end)

      conn = post_token_with_content_type(client_credentials_params(), "text/plain")

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] == "unsupported token request Content-Type: text/plain"
    end

    test "rejects a non-UTF-8 Content-Type without echoing it" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for unsupported Content-Type") end)

      for content_type <- [<<"text/", 0xFF>>, <<0xFF>>, <<0xC3>>] do
        conn = post_token_with_content_type(client_credentials_params(), content_type)

        assert conn.status == 400
        assert body(conn)["error"] == "invalid_request"
        assert body(conn)["error_description"] == "unsupported token request Content-Type"
      end
    end

    test "echoes only a syntactically valid media type in the error description" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for unsupported Content-Type") end)

      for content_type <- [~s(text/"plain"), "text/pl\\ain", "téxt/plain", "text plain", "text/", ""] do
        conn = post_token_with_content_type(client_credentials_params(), content_type)

        assert conn.status == 400
        assert body(conn)["error"] == "invalid_request"
        assert body(conn)["error_description"] == "unsupported token request Content-Type"
      end
    end

    test "accepts application/x-www-form-urlencoded token requests" do
      enable_minting()

      conn = post_token_with_content_type(client_credentials_params(), @form_content_type)

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
    end

    test "accepts application/json token requests" do
      enable_minting()

      conn = post_token_with_content_type(client_credentials_params(), @json_content_type <> "; charset=utf-8")

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
    end
  end

  describe "DPoP proof framing (RFC 9449 §4.3)" do
    test "rejects a token request carrying more than one DPoP header before client authentication" do
      put_config(load_client: fn _id -> flunk("client lookup must not run for a multi-proof request") end)

      params = client_credentials_params()

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type()
        |> with_extra_req_headers([{"dpop", dpop_proof([])}, {"dpop", dpop_proof([])}])
        |> TokenController.create(params)

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_dpop_proof"
      assert body(conn)["error_description"] == "Multiple DPoP proof JWTs in request"
    end

    test "a denial with an unfetched request body falls back to the action params (no Unfetched crash)" do
      # In the real Plug pipeline a denied/unsupported Content-Type leaves
      # `body_params` an `%Unfetched{}` struct (Plug.Test pre-parses it, so this
      # is constructed explicitly). The struct IS a map, so the denial path must
      # not treat it as parsed params and then access keys on it.
      put_config(load_client: fn _id -> flunk("client lookup must not run for an unsupported Content-Type") end)

      params = client_credentials_params()

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> put_token_content_type("text/plain")
        |> Map.put(:body_params, %Unfetched{aspect: :body_params})
        |> TokenController.create(params)

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] =~ "unsupported token request Content-Type"
    end
  end

  describe "response framing" do
    test "every response carries no-store cache headers (RFC 7234 §5.2)" do
      conn = post_token(%{"grant_type" => "client_credentials"})

      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "pragma") == ["no-cache"]
    end

    test "the use_dpop_nonce error also carries no-store headers" do
      start_nonce_store()

      put_config(
        dpop_enabled: true,
        dpop_nonce_required: true,
        nonce_store: Attesto.DPoP.NonceStore.ETS
      )

      conn = post_dpop("client_credentials", dpop_proof(nonce: nil))

      assert body(conn)["error"] == "use_dpop_nonce"
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "pragma") == ["no-cache"]
    end
  end

  describe "denial events" do
    test "delivers refresh reuse before the ordinary denial without credential material" do
      capture_events()
      enable_minting()
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_sub-1",
          scope: ["read"],
          client_id: "public-1",
          issuer: "https://issuer.example"
        })

      put_config(
        refresh_store: refresh_store,
        refresh_token_rotation_grace_seconds: 0
      )

      params = %{
        "grant_type" => "refresh_token",
        "client_id" => "public-1",
        "refresh_token" => refresh_token
      }

      assert post_token(params).status == 200

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :refresh_rotated,
                        client_id: "public-1",
                        subject: "oc_sub-1"
                      }}

      assert post_token(params).status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :refresh_reuse_detected,
                        client_id: "public-1",
                        grant_type: "refresh_token",
                        result: :reuse_detected
                      } = reuse_event}

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "public-1",
                        grant_type: "refresh_token",
                        result: "invalid_grant"
                      } = denial_event}

      refute inspect([reuse_event, denial_event]) =~ refresh_token
    end

    test "emits token_denied for invalid client authentication" do
      capture_events()

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "wrong",
          "scope" => "read"
        })

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "confidential-1",
                        grant_type: "client_credentials",
                        scope: "read",
                        result: "invalid_client",
                        metadata: metadata
                      }}

      assert metadata.client_id == "confidential-1"
      assert metadata.reason == :invalid_client
      assert metadata.error == "invalid_client"
      assert metadata.http_status == 400
      assert metadata.token_type == "Bearer"
      assert metadata.sender_constraint == :none
      assert metadata.cnf == nil
    end

    test "emits token_denied with attempted DPoP metadata for unknown clients" do
      capture_events()
      proof = dpop_proof([])

      params = %{
        "grant_type" => "client_credentials",
        "client_id" => "does-not-exist",
        "client_secret" => "whatever",
        "scope" => "read"
      }

      %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

      conn =
        %{base | scheme: :https, host: "issuer.example", port: 443}
        |> put_token_content_type()
        |> put_req_header("dpop", proof)
        |> TokenController.create(params)

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "does-not-exist",
                        grant_type: "client_credentials",
                        scope: "read",
                        result: "invalid_client",
                        metadata: metadata
                      }}

      assert metadata.client_id == "does-not-exist"
      assert metadata.reason == :invalid_client
      assert metadata.error == "invalid_client"
      assert metadata.token_type == "DPoP"
      assert metadata.sender_constraint == :dpop
      assert metadata.cnf == nil
    end

    test "emits token_denied when a valid client omits grant_type" do
      capture_events()

      conn =
        post_token(%{
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "scope" => "read"
        })

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "confidential-1",
                        grant_type: nil,
                        scope: "read",
                        result: "invalid_request"
                      }}
    end

    @tag registered_auth_method: :private_key_jwt
    test "missing-grant audit retains a private_key_jwt authenticated client_id" do
      capture_events()
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

      conn =
        post_token(%{
          "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
          "client_assertion" => client_assertion(client_key, "confidential-1"),
          "scope" => "read"
        })

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "confidential-1",
                        grant_type: nil,
                        scope: "read",
                        result: "invalid_request",
                        metadata: %{client_id: "confidential-1"}
                      }}
    end

    test "emits token_denied for unsupported grants after client authentication" do
      capture_events()

      conn =
        post_token(%{
          "grant_type" => "password",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t"
        })

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "confidential-1",
                        grant_type: "password",
                        result: "unsupported_grant_type"
                      }}
    end

    test "emits token_denied for invalid scope decisions with sender-constraint metadata" do
      capture_events()
      enable_minting()
      put_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)

      conn = post_dpop("client_credentials", dpop_proof([]))

      assert conn.status == 400

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_denied,
                        client_id: "confidential-1",
                        grant_type: "client_credentials",
                        scope: "read",
                        result: "invalid_scope",
                        metadata: metadata
                      }}

      assert metadata.client_id == "confidential-1"
      assert metadata.reason == :invalid_scope
      assert metadata.error == "invalid_scope"
      assert metadata.token_type == "DPoP"
      assert metadata.sender_constraint == :dpop
      assert metadata.cnf == nil
    end
  end

  # FIX 1 - PUBLIC-CLIENT ENFORCEMENT (RFC 6749 §2.1 / §2.3.1).
  describe "public-client enforcement (RFC 6749 §2.1)" do
    test "a confidential client cannot authenticate with client_id and no secret" do
      enable_minting()

      # `confidential-1` is NOT public; presenting only its client_id (no
      # secret) must be rejected, not admitted as a public client.
      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
    end

    test "a public client is admitted secretless on the authorization-code path" do
      # RFC 6749 §2.1: a public client is identified by client_id with no secret.
      # Admission is proven on a grant a public client MAY use - authorization_code
      # with PKCE - since client_credentials is confidential-only (see below).
      enable_minting()
      put_config(code_store: start_code_store("oc_sub-1", ["read"]))

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
    end

    test "a public client is rejected on client_credentials (RFC 6749 §4.4)" do
      # client_credentials authenticates the client AS the principal, so it is
      # confidential-only. A public client (no credential) must not mint with it,
      # regardless of whether the host wired :client_grant_types.
      enable_minting()

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "public-1",
          "scope" => "read"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] =~ "confidential"
    end

    test "fails closed when :client_public? is not configured" do
      enable_minting()
      # Remove the discriminator: every client must then be treated as
      # confidential, so a secretless request is rejected.
      put_config(client_public?: nil)

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "public-1"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end
  end

  # FIX 2 - mTLS BINDING (RFC 8705).
  describe "mTLS certificate binding (RFC 8705)" do
    test "binds cnf.x5t#S256 to the presented certificate thumbprint" do
      enable_minting()
      der = self_signed_cert_der()
      {:ok, thumbprint} = Attesto.MTLS.compute_thumbprint(der)

      put_config(
        mtls_enabled: true,
        cert_der: fn _conn -> der end,
        trusted_proxies: [:loopback],
        client_requires_mtls?: fn _client -> true end
      )

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "scope" => "read"
        })

      assert conn.status == 200
      # RFC 8705 §3.1: mTLS-bound tokens keep the Bearer type.
      assert body(conn)["token_type"] == "Bearer"

      claims = peek_claims(body(conn)["access_token"])
      assert get_in(claims, ["cnf", "x5t#S256"]) == thumbprint
    end

    test "an mTLS-required client calling without a certificate is rejected, not downgraded" do
      enable_minting()

      put_config(
        mtls_enabled: true,
        cert_der: fn _conn -> nil end,
        trusted_proxies: [:loopback],
        client_requires_mtls?: fn _client -> true end
      )

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] =~ "certificate"
    end

    test "a public client's refresh token is bound to its certificate" do
      {first, refresh_token} = issue_certificate_bound_refresh("public-1", %{})
      {:ok, thumbprint} = Attesto.MTLS.compute_thumbprint(first)

      refresh = fn token ->
        post_token(%{"grant_type" => "refresh_token", "client_id" => "public-1", "refresh_token" => token})
      end

      for {der, reason} <- [{nil, "required"}, {self_signed_cert_der(), "does not match"}] do
        put_config(cert_der: fn _conn -> der end)
        refused = refresh.(refresh_token)
        assert refused.status == 400
        assert body(refused)["error"] == "invalid_grant"
        assert body(refused)["error_description"] =~ reason
      end

      assert {:ok, %{consumed: false}} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))

      put_config(cert_der: fn _conn -> first end)
      rotated = refresh.(refresh_token)
      assert rotated.status == 200
      assert peek_claims(body(rotated)["access_token"])["cnf"]["x5t#S256"] == thumbprint
      refute body(rotated)["access_token"] |> peek_claims() |> inspect() =~ "urn:attesto:refresh-token"

      put_config(cert_der: fn _conn -> self_signed_cert_der() end)
      assert body(refresh.(body(rotated)["refresh_token"]))["error"] == "invalid_grant"
    end

    test "a confidential client may replace its certificate between refreshes" do
      {_first, refresh_token} =
        issue_certificate_bound_refresh("confidential-1", %{"client_secret" => "s3cr3t"})

      second = self_signed_cert_der()
      {:ok, thumbprint} = Attesto.MTLS.compute_thumbprint(second)
      put_config(cert_der: fn _conn -> second end)

      rotated =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "refresh_token" => refresh_token
        })

      assert rotated.status == 200
      assert peek_claims(body(rotated)["access_token"])["cnf"]["x5t#S256"] == thumbprint
    end

    defp issue_certificate_bound_refresh(client_id, credentials) do
      enable_minting()
      start_refresh_store()
      code_store = start_code_store("oc_sub-1", ["openid", "offline_access"], client_id: client_id)
      der = self_signed_cert_der()

      put_config(
        code_store: code_store,
        refresh_store: Attesto.RefreshStore.ETS,
        mtls_enabled: true,
        cert_der: fn _conn -> der end,
        trusted_proxies: [:loopback]
      )

      initial =
        post_token(
          Map.merge(credentials, %{
            "grant_type" => "authorization_code",
            "client_id" => client_id,
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          })
        )

      assert initial.status == 200
      {der, body(initial)["refresh_token"]}
    end

    test "AS-wide DPoP plus a per-client mTLS requirement returns a bounded OAuth error" do
      enable_minting()
      {proof, _jkt} = dpop_proof_and_jkt([])

      put_config(
        dpop_bound_access_tokens_required: true,
        mtls_enabled: true,
        cert_der: fn _conn -> nil end,
        trusted_proxies: [:loopback],
        client_requires_mtls?: fn _client -> true end
      )

      conn = post_dpop("client_credentials", proof)

      assert conn.status == 400

      assert body(conn) == %{
               "error" => "invalid_client",
               "error_description" => "client sender-constraint policy is contradictory"
             }
    end
  end

  # FIX 3 - DPoP NONCE (RFC 9449 §8/§9).
  describe "DPoP proof replay (RFC 9449 §11.1)" do
    test "emits token_issued with DPoP binding metadata" do
      capture_events()
      enable_minting()
      put_config(dpop_enabled: true)

      {proof, jkt} = dpop_proof_and_jkt([])

      conn = post_dpop("client_credentials", proof)

      assert conn.status == 200
      assert body(conn)["token_type"] == "DPoP"

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_issued,
                        grant_type: "client_credentials",
                        subject: nil,
                        metadata: metadata
                      }}

      assert metadata.token_type == "DPoP"
      assert metadata.sender_constraint == :dpop
      assert metadata.cnf == %{"jkt" => jkt}
    end

    test "a replayed DPoP proof is rejected at the token endpoint" do
      enable_minting()
      start_supervised!({ReplayCache, single_node?: true})
      # The base setup stubs :replay_check to always allow; use the real,
      # jti-recording cache here so the replay is actually rejected.
      put_config(dpop_enabled: true, replay_check: &ReplayCache.check_and_record/2)

      # One proof, presented twice. The first use mints a DPoP-bound token; the
      # replay carries the same `jti`, which the endpoint must record and reject.
      proof = dpop_proof(nonce: nil)

      first = post_dpop("client_credentials", proof)
      assert first.status == 200
      assert body(first)["token_type"] == "DPoP"

      second = post_dpop("client_credentials", proof)
      assert second.status == 400
      assert body(second)["error"] == "invalid_dpop_proof"
    end

    # A public client (RFC 6749 §2.1) presents a `client_id` and no credential,
    # so at the point a token request resolves its sender constraint the caller
    # may be anyone who knows a registered public client's identifier. Claiming
    # the proof's `jti` there let such a caller write one replay-store row per
    # request, for the cost of a signature, using a bogus grant - the same
    # unbounded-write the resource-server plug was fixed for.
    #
    # The claim is now made only after the grant validates, so a request that
    # never had a grant leaves nothing behind.
    # The deferral must not overshoot. Grant validation is DESTRUCTIVE - the
    # code is consumed, the refresh parent rotated - so committing after it
    # meant a replayed proof burned a real grant: the credential was spent and
    # the request then refused, costing its legitimate holder the grant. The
    # claim now lands after a non-destructive check that the grant exists and
    # before it is consumed.
    test "a replayed proof does not consume the authorization code it was replayed against" do
      enable_minting()
      start_supervised!({ReplayCache, single_node?: true})

      code_store = start_code_store("oc_sub-1", ["read"])

      put_config(
        dpop_enabled: true,
        replay_check: &ReplayCache.check_and_record/2,
        code_store: code_store
      )

      code = Process.get(:auth_code)
      {proof, jkt} = dpop_proof_and_jkt(nonce: nil)

      # Burn the proof's NAMESPACED replay identity (the jkt:jti digest the
      # verifier records, not the raw jti) on an unrelated request, so the next
      # use is a replay.
      replay_key = :sha256 |> :crypto.hash(jkt <> ":" <> peek_jti(proof)) |> Base.url_encode64(padding: false)
      assert :ok = ReplayCache.check_and_record(replay_key, 60)

      conn = post_public_code_grant(proof, code)
      assert conn.status == 400
      assert body(conn)["error"] == "invalid_dpop_proof"

      # The code must still be there: a refused request may not spend it.
      assert {:ok, _entry} = code_store.read(Attesto.Secret.hash(code)),
             "a replayed proof consumed the authorization code it was refused for"
    end

    test "a public client with a bogus grant cannot write to the replay store" do
      enable_minting()
      start_supervised!({ReplayCache, single_node?: true})

      put_config(
        dpop_enabled: true,
        replay_check: &ReplayCache.check_and_record/2,
        code_store: start_code_store("oc_sub-1", ["read"])
      )

      before = ReplayCache.size()

      # Fresh proofs, each with its own jti, paired with an authorization code
      # that does not exist. No client credential is presented.
      for _ <- 1..5 do
        conn = post_public_code_grant(dpop_proof(nonce: nil), "not-a-real-code")

        # Pin the reason, not just the rejection: a regression that refused
        # `public-1` during client resolution - before the proof was ever
        # verified - would also leave the store empty and pass otherwise.
        assert conn.status == 400
        assert body(conn)["error"] == "invalid_grant"
      end

      assert ReplayCache.size() == before,
             "a caller who proved nothing wrote #{ReplayCache.size() - before} row(s) to the replay store"
    end
  end

  describe "DPoP nonce enforcement (RFC 9449 §8)" do
    test "a required-but-absent nonce yields use_dpop_nonce with a fresh DPoP-Nonce header" do
      enable_minting()
      start_nonce_store()

      put_config(
        dpop_enabled: true,
        dpop_nonce_required: true,
        nonce_store: Attesto.DPoP.NonceStore.ETS
      )

      conn = post_dpop("client_credentials", dpop_proof(nonce: nil))

      assert conn.status == 400
      assert body(conn)["error"] == "use_dpop_nonce"
      assert [nonce] = get_resp_header(conn, "dpop-nonce")
      assert nonce != ""
    end

    test "an invalid nonce is rejected with a fresh DPoP-Nonce header" do
      enable_minting()
      start_nonce_store()

      put_config(
        dpop_enabled: true,
        dpop_nonce_required: true,
        nonce_store: Attesto.DPoP.NonceStore.ETS
      )

      conn = post_dpop("client_credentials", dpop_proof(nonce: "stale-nonce"))

      assert body(conn)["error"] == "use_dpop_nonce"
      assert [_fresh] = get_resp_header(conn, "dpop-nonce")
    end

    test "a valid server-issued nonce lets the proof through and mints a DPoP token" do
      enable_minting()
      start_nonce_store()

      nonce = Attesto.DPoP.NonceStore.ETS.issue()

      put_config(
        dpop_enabled: true,
        dpop_nonce_required: true,
        nonce_store: Attesto.DPoP.NonceStore.ETS
      )

      conn = post_dpop("client_credentials", dpop_proof(nonce: nonce, scope: "read"))

      assert conn.status == 200
      assert body(conn)["token_type"] == "DPoP"
    end

    test "the AS-wide policy binds a client-credentials access token to the presented proof" do
      enable_minting()
      {proof, jkt} = dpop_proof_and_jkt([])

      put_config(dpop_bound_access_tokens_required: true)

      conn = post_dpop("client_credentials", proof)

      assert conn.status == 200
      assert body(conn)["token_type"] == "DPoP"
      assert peek_claims(body(conn)["access_token"])["cnf"]["jkt"] == jkt
    end

    test "the AS-wide policy binds an authorization-code access token to the presented proof" do
      enable_minting()
      code_store = start_code_store("oc_sub-1", ["openid"])
      {proof, jkt} = dpop_proof_and_jkt([])

      put_config(
        code_store: code_store,
        dpop_bound_access_tokens_required: true
      )

      conn =
        post_dpop_auth_code(
          %{
            "client_id" => "public-1",
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          },
          proof
        )

      assert conn.status == 200
      assert body(conn)["token_type"] == "DPoP"
      assert peek_claims(body(conn)["access_token"])["cnf"]["jkt"] == jkt
    end

    @tag registered_auth_method: :client_secret_basic
    test "enabling AS-wide DPoP migrates an existing unbound confidential refresh token" do
      enable_minting()
      start_refresh_store()

      code_store =
        start_unbound_confidential_code_store(
          "oc_sub-1",
          ["openid", "offline_access"],
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        )

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        require_pkce: false
      )

      initial =
        post_token_with_basic_auth(%{
          "grant_type" => "authorization_code",
          "code" => Process.get(:auth_code),
          "redirect_uri" => @redirect_uri,
          "code_verifier" => @code_verifier
        })

      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert {:ok, stored} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert stored.data.dpop_jkt == nil

      put_config(dpop_bound_access_tokens_required: true)

      refused =
        post_token_with_basic_auth(%{
          "grant_type" => "refresh_token",
          "refresh_token" => refresh_token,
          "scope" => "openid offline_access"
        })

      assert refused.status == 400
      assert body(refused)["error"] == "invalid_request"
      assert body(refused)["error_description"] =~ "DPoP"
      assert {:ok, %{consumed: false}} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))

      {proof, jkt} = dpop_proof_and_jkt([])
      rotated = post_dpop_confidential_refresh(refresh_token, proof)

      assert rotated.status == 200
      assert body(rotated)["token_type"] == "DPoP"
      assert peek_claims(body(rotated)["access_token"])["cnf"]["jkt"] == jkt
    end

    test "a DPoP-required client calling without proof is rejected, not downgraded" do
      enable_minting()

      put_config(
        dpop_enabled: true,
        client_requires_dpop?: fn _client -> true end
      )

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "scope" => "read"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] =~ "DPoP"
    end

    test "a DPoP-required authorization-code client calling without proof is rejected" do
      enable_minting()
      code_store = start_code_store("oc_sub-1", ["openid"])

      put_config(
        code_store: code_store,
        dpop_enabled: true,
        client_requires_dpop?: fn _client -> true end
      )

      conn = post_auth_code()

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] =~ "DPoP"
    end

    test "a DPoP-bound authorization code rejects a different token proof key" do
      enable_minting()
      {_bound_proof, bound_jkt} = dpop_proof_and_jkt([])
      code_store = start_dpop_code_store("oc_sub-1", ["openid"], bound_jkt)
      put_config(code_store: code_store, dpop_enabled: true)

      {wrong_proof, _wrong_jkt} = dpop_proof_and_jkt([])

      conn =
        post_dpop_auth_code(
          %{
            "client_id" => "public-1",
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          },
          wrong_proof
        )

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_grant"
    end

    test "a DPoP-bound authorization code redeems with the matching token proof key" do
      enable_minting()
      {proof, jkt} = dpop_proof_and_jkt([])
      code_store = start_dpop_code_store("oc_sub-1", ["openid"], jkt)
      put_config(code_store: code_store, dpop_enabled: true)

      conn =
        post_dpop_auth_code(
          %{
            "client_id" => "public-1",
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          },
          proof
        )

      assert conn.status == 200
      assert body(conn)["token_type"] == "DPoP"
    end

    test "a DPoP-bound code is not inspected before client authentication" do
      enable_minting()
      {_proof, jkt} = dpop_proof_and_jkt([])
      code_store = start_dpop_code_store("oc_sub-1", ["openid"], jkt)
      put_config(code_store: code_store, dpop_enabled: true)

      code = Process.get(:auth_code)

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "code" => code,
          "code_verifier" => @code_verifier,
          "redirect_uri" => @redirect_uri
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"

      # Client authentication fails before grant lookup or consumption, so the
      # same code remains available for a correctly authenticated DPoP retry.
      assert Attesto.AuthorizationCode.dpop_bound?(code_store, code)
    end

    test "a plain (non-DPoP) code with no client auth still reports invalid_client" do
      enable_minting()
      code_store = start_code_store("oc_sub-1", ["read"])
      put_config(code_store: code_store)

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "code" => Process.get(:auth_code),
          "code_verifier" => @code_verifier,
          "redirect_uri" => @redirect_uri
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end
  end

  # FIX 4 - REVOCATION via load_client (the documented control is the lookup).
  describe "client revocation via :load_client (RFC 7009)" do
    test "a revoked client is rejected on the public (secretless) path too" do
      enable_minting()
      put_config(client_public?: fn _client -> true end)

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "revoked-1"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
    end
  end

  describe "token exchange grant (RFC 8693)" do
    test "exchanges an Attesto access token into a downscoped access token" do
      enable_minting()
      put_config(authorization_grant_id_claim: @authorization_grant_id_claim)

      # The subject token's grant ID is carried forward: the exchanged token
      # derives from that grant, and the value is under the same signature
      # as the subject token's `sub` and `scope`.

      {:ok, %{access_token: subject_token}} =
        Attesto.Token.mint(attesto_config(), %{
          kind: "client",
          sub: "oc_subject",
          scopes: ["documents.read", "documents.write"],
          claims: %{
            "client_id" => "subject-client",
            @authorization_grant_id_claim => "subject-grant"
          }
        })

      conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => subject_token,
          "scope" => "documents.read"
        })

      assert conn.status == 200
      response = body(conn)
      assert response["issued_token_type"] == "urn:ietf:params:oauth:token-type:access_token"
      assert response["scope"] == "documents.read"
      assert {:ok, claims} = Attesto.Token.verify(attesto_config(), response["access_token"])
      assert claims["sub"] == "oc_subject"
      assert claims["scope"] == "documents.read"
      assert claims[@authorization_grant_id_claim] == "subject-grant"
    end

    test "rejects a requested scope beyond the subject token (RFC 8693 §2.1)" do
      enable_minting()

      {:ok, %{access_token: subject_token}} =
        Attesto.Token.mint(attesto_config(), %{
          kind: "client",
          sub: "oc_subject",
          scopes: ["documents.read"],
          claims: %{"client_id" => "subject-client"}
        })

      conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => subject_token,
          # The subject token carries only documents.read; also asking for
          # documents.write would broaden authority, which §2.1 forbids.
          "scope" => "documents.read documents.write"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_scope"
    end

    test "rejects a grant_type the host removed from :grant_types_supported (RFC 8414 §2)" do
      enable_minting()
      put_config(grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"])

      {:ok, %{access_token: subject_token}} =
        Attesto.Token.mint(attesto_config(), %{
          kind: "client",
          sub: "oc_subject",
          scopes: ["documents.read"],
          claims: %{"client_id" => "subject-client"}
        })

      conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => subject_token,
          "scope" => "documents.read"
        })

      # token-exchange is dropped from the advertised set, so the endpoint rejects
      # it before any per-client check or dispatch.
      assert conn.status == 400
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "a public client is rejected on token-exchange (confidential-only)" do
      enable_minting()

      # A public client proved possession of no client credential, so it may not
      # mint fresh authority off a presented token. Rejected before the subject
      # token is even examined (RFC 8693 / RFC 6749 §4.4 class).
      conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "public-1",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => "irrelevant"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    test "identity chaining issues a JWT authorization grant with token_type N_A when enabled" do
      enable_minting()
      domain_b = "https://as-b.example"

      subject_token =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "scope" => "documents.read"
        })
        |> body()
        |> Map.fetch!("access_token")

      put_config(
        identity_chaining: [
          enabled: true,
          allowed_audiences: [domain_b],
          requested_token_types: ["urn:ietf:params:oauth:token-type:jwt", "urn:ietf:params:oauth:token-type:id-jag"],
          assertion_lifetime_seconds: 60
        ]
      )

      conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => subject_token,
          "requested_token_type" => "urn:ietf:params:oauth:token-type:id-jag",
          "audience" => domain_b,
          "scope" => "documents.read"
        })

      assert conn.status == 200
      res = body(conn)
      assert res["token_type"] == "N_A"
      assert res["issued_token_type"] == "urn:ietf:params:oauth:token-type:id-jag"
      assert is_integer(res["expires_in"]) and res["expires_in"] <= 60
      refute Map.has_key?(res, "refresh_token")

      jwk = Keystore.verification_pems() |> hd() |> JOSE.JWK.from_pem()
      {_kty, pub} = JOSE.JWK.to_public_map(jwk)
      jwks = %{"keys" => [Map.merge(pub, %{"kid" => JOSE.JWK.thumbprint(jwk), "use" => "sig"})]}

      assert {:ok, claims} =
               Attesto.IdentityAssertion.verify(res["access_token"], jwks,
                 issuer: "https://issuer.example",
                 audience: domain_b,
                 client_id: "confidential-1"
               )

      assert claims["scope"] == "documents.read"

      # Draft-17 request omitting requested_token_type emits typ: "JWT" and issued_token_type: "...:jwt".
      jwt_conn =
        post_token(%{
          "grant_type" => "urn:ietf:params:oauth:grant-type:token-exchange",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "subject_token_type" => "urn:ietf:params:oauth:token-type:access_token",
          "subject_token" => subject_token,
          "resource" => domain_b,
          "scope" => "documents.read"
        })

      assert jwt_conn.status == 200
      jwt_res = body(jwt_conn)
      assert jwt_res["token_type"] == "N_A"
      assert jwt_res["issued_token_type"] == "urn:ietf:params:oauth:token-type:jwt"
      assert {:ok, %{"typ" => "JWT"}} = Attesto.JWS.peek_json(jwt_res["access_token"], :protected)
    end
  end

  describe "authorization-grant ID claim" do
    @tag :ecto
    test "preserves authorization provenance through refresh rotation and retry" do
      enable_minting()
      family_id = "AAAAAAAAAAAAAAAAAAAAAA"

      code_store =
        start_code_store("oc_sub-1", ["read", "offline_access"],
          family_id: family_id,
          claims: %{@authorization_grant_id_claim => "code-spoof"}
        )

      code_hash = Process.get(:auth_code) |> Attesto.Secret.hash()
      assert {:ok, authorization} = code_store.read(code_hash)
      assert authorization.data.family_id == family_id

      put_config(
        refresh_store: EctoRefreshStore,
        sweep_interval_ms: 1_000,
        code_store: code_store,
        authorization_grant_id_claim: @authorization_grant_id_claim,
        build_principal: fn _client, subject, scope ->
          %{
            kind: "client",
            sub: ensure_sub(subject),
            scopes: scope,
            claims: %{@authorization_grant_id_claim => "principal-spoof"}
          }
        end
      )

      initial = post_auth_code()
      assert initial.status == 200
      initial_body = body(initial)
      initial_claims = peek_claims(initial_body["access_token"])
      assert initial_claims[@authorization_grant_id_claim] == family_id

      assert {:ok, initial_refresh} =
               EctoRefreshStore.get(Attesto.Secret.hash(initial_body["refresh_token"]))

      # Attesto 2.0 owns refresh-family identifiers. The authorization code's
      # family is provenance for the configured public claim, not public
      # refresh-token rotation state.
      refute initial_refresh.family_id == family_id

      refresh_params = %{
        "grant_type" => "refresh_token",
        "client_id" => "public-1",
        "refresh_token" => initial_body["refresh_token"]
      }

      rotated = post_token(refresh_params)
      assert rotated.status == 200
      rotated_body = body(rotated)
      rotated_claims = peek_claims(rotated_body["access_token"])
      assert rotated_claims[@authorization_grant_id_claim] == family_id
      refute rotated_claims["jti"] == initial_claims["jti"]

      parent =
        AttestoPhoenix.TestRepo.get_by!(RefreshToken,
          token_hash: Attesto.Secret.hash(initial_body["refresh_token"])
        )

      assert %{"v" => 2, "ciphertext" => ciphertext} = parent.successor
      assert is_binary(ciphertext)
      refute inspect(parent.successor) =~ rotated_body["refresh_token"]

      retry = post_token(refresh_params)
      assert retry.status == 200
      retry_body = body(retry)
      retry_claims = peek_claims(retry_body["access_token"])
      assert retry_body["refresh_token"] == rotated_body["refresh_token"]
      assert retry_claims[@authorization_grant_id_claim] == family_id
      refute retry_claims["jti"] in [initial_claims["jti"], rotated_claims["jti"]]
    end

    @tag :ecto
    test "a code with no family_id keeps the claim absent through rotation, while still starting a refresh family" do
      enable_minting()

      # No `family_id:` - `Attesto.AuthorizationCode.issue/2` never generates
      # one, so this is the host-driven "code carried no family" state.
      code_store = start_code_store("oc_sub-1", ["read", "offline_access"])

      code_hash = Process.get(:auth_code) |> Attesto.Secret.hash()
      assert {:ok, authorization} = code_store.read(code_hash)
      assert is_nil(authorization.data.family_id)

      put_config(
        refresh_store: EctoRefreshStore,
        sweep_interval_ms: 1_000,
        code_store: code_store,
        authorization_grant_id_claim: @authorization_grant_id_claim
      )

      initial = post_auth_code()
      assert initial.status == 200
      initial_body = body(initial)
      refute Map.has_key?(peek_claims(initial_body["access_token"]), @authorization_grant_id_claim)

      # The refresh family IS generated and persisted - only the public claim is
      # gated. Refresh rotation continues normally, and refresh reuse detection
      # still revokes the family on a nil-origin grant.
      assert {:ok, initial_refresh} =
               EctoRefreshStore.get(Attesto.Secret.hash(initial_body["refresh_token"]))

      assert is_binary(initial_refresh.family_id)
      assert initial_refresh.family_id != ""

      rotated =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => initial_body["refresh_token"]
        })

      assert rotated.status == 200
      rotated_claims = peek_claims(body(rotated)["access_token"])

      # The generated refresh family must NOT be mistaken for eligibility.
      refute Map.has_key?(rotated_claims, @authorization_grant_id_claim)
      refute rotated_claims[@authorization_grant_id_claim] == initial_refresh.family_id
    end

    test "ETS refresh rotation preserves authorization-code provenance and the family claim" do
      enable_minting()
      refresh_store = start_refresh_store()
      family_id = "DDDDDDDDDDDDDDDDDDDDDD"
      code_store = start_code_store("oc_sub-1", ["read", "offline_access"], family_id: family_id)

      put_config(
        refresh_store: refresh_store,
        code_store: code_store,
        authorization_grant_id_claim: @authorization_grant_id_claim
      )

      initial = post_auth_code()
      assert initial.status == 200
      initial_body = body(initial)
      assert peek_claims(initial_body["access_token"])[@authorization_grant_id_claim] == family_id

      rotated =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => initial_body["refresh_token"]
        })

      assert rotated.status == 200
      assert peek_claims(body(rotated)["access_token"])[@authorization_grant_id_claim] == family_id
    end

    test "access-only authorization codes get the claim without a refresh row" do
      enable_minting()
      start_refresh_store()
      family_id = "BBBBBBBBBBBBBBBBBBBBBB"
      code_store = start_code_store("oc_sub-1", ["read"], family_id: family_id)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        authorization_grant_id_claim: @authorization_grant_id_claim,
        issue_refresh_token?: fn _client, _scope -> false end
      )

      response = post_auth_code()
      assert response.status == 200
      response_body = body(response)
      assert peek_claims(response_body["access_token"])[@authorization_grant_id_claim] == family_id
      refute Map.has_key?(response_body, "refresh_token")
      assert :ets.tab2list(Attesto.RefreshStore.ETS) == []
    end

    test "is not emitted when unconfigured" do
      enable_minting()
      code_store = start_code_store("oc_sub-1", ["read"], family_id: "CCCCCCCCCCCCCCCCCCCCCC")
      put_config(code_store: code_store)

      response = post_auth_code()
      assert response.status == 200
      refute Map.has_key?(peek_claims(body(response)["access_token"]), @authorization_grant_id_claim)
    end

    test "unsupported grants strip a host-fabricated value" do
      enable_minting()

      put_config(
        authorization_grant_id_claim: @authorization_grant_id_claim,
        build_principal: fn _client, subject, scope ->
          %{
            kind: "client",
            sub: ensure_sub(subject),
            scopes: scope,
            claims: %{@authorization_grant_id_claim => "principal-spoof"}
          }
        end
      )

      response = post_token(client_credentials_params())
      assert response.status == 200
      refute Map.has_key?(peek_claims(body(response)["access_token"]), @authorization_grant_id_claim)
    end
  end

  # FIX 5 - INITIAL REFRESH-TOKEN ISSUANCE (RFC 6749 §4.1.4 / §6).
  describe "refresh-token invalid_grant descriptions (RFC 6749 §5.2)" do
    setup do
      enable_minting()
      start_refresh_store()
      code_store = start_code_store("oc_sub-1", ["read", "offline_access"])

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        refresh_token_rotation_grace_seconds: 0
      )

      initial = post_auth_code()
      assert initial.status == 200
      %{refresh: body(initial)["refresh_token"]}
    end

    test "a reused refresh token says every token from the authorization was revoked", %{refresh: refresh} do
      assert post_refresh(refresh).status == 200

      assert_refresh_refused(
        post_refresh(refresh),
        "the refresh token was already used; every token from this authorization has been revoked"
      )
    end

    test "a refresh token whose authorization was revoked says it is invalid or revoked", %{refresh: refresh} do
      {:ok, entry} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh))
      :ok = Attesto.RefreshStore.ETS.revoke_family(entry.family_id)

      assert_refresh_refused(post_refresh(refresh), "the refresh token is invalid or its authorization was revoked")
    end

    test "an expired refresh token says it expired" do
      put_config(refresh_token_ttl: 1)
      Process.put(:auth_code, nil)
      code_store = start_code_store("oc_sub-1", ["read", "offline_access"])
      put_config(code_store: code_store)
      initial = post_auth_code()
      assert initial.status == 200
      Process.sleep(1_100)

      assert_refresh_refused(post_refresh(body(initial)["refresh_token"]), "the refresh token has expired")
    end

    test "an unknown refresh token gets the same description as a revoked one" do
      assert_refresh_refused(
        post_refresh(Attesto.Secret.generate(32)),
        "the refresh token is invalid or its authorization was revoked"
      )
    end

    test "a refresh token presented by another client gets the unknown-token description", %{refresh: refresh} do
      conn =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "refresh_token" => refresh
        })

      assert_refresh_refused(conn, "the refresh token is invalid or its authorization was revoked")
    end

    test "another client presenting an expired refresh token gets the unknown-token description" do
      put_config(refresh_token_ttl: 1)
      Process.put(:auth_code, nil)
      put_config(code_store: start_code_store("oc_sub-1", ["read", "offline_access"]))
      initial = post_auth_code()
      assert initial.status == 200
      Process.sleep(1_100)

      conn =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "refresh_token" => body(initial)["refresh_token"]
        })

      assert_refresh_refused(conn, "the refresh token is invalid or its authorization was revoked")
      assert_refresh_refused(post_refresh(body(initial)["refresh_token"]), "the refresh token has expired")
    end

    test "another client presenting a rotated refresh token gets the unknown-token description and revokes nothing",
         %{refresh: refresh} do
      rotated = post_refresh(refresh)
      assert rotated.status == 200

      conn =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "refresh_token" => refresh
        })

      assert_refresh_refused(conn, "the refresh token is invalid or its authorization was revoked")
      assert post_refresh(body(rotated)["refresh_token"]).status == 200
    end
  end

  describe "initial refresh-token issuance (RFC 6749 §6)" do
    for {backend, label} <- [{Attesto.RefreshStore.ETS, "ETS"}, {EctoRefreshStore, "Postgres"}] do
      @tag ecto: backend == EctoRefreshStore
      @tag registered_auth_method: :attest_jwt_client_auth
      test "#{label} attested refresh families bind the Client Instance Key independently of DPoP" do
        enable_minting()
        refresh_store = attested_refresh_store(unquote(backend))
        provider = JOSE.JWK.generate_key({:ec, "P-256"})
        instance = JOSE.JWK.generate_key({:ec, "P-256"})
        instance_jkt = JOSE.JWK.thumbprint(instance)
        dpop_key = JOSE.JWK.generate_key({:ec, "P-256"})

        code_store =
          start_unbound_confidential_code_store("oc_sub-1", ["read", "offline_access"],
            code_challenge: @code_challenge,
            code_challenge_method: "S256",
            claims: %{"credential_configuration_ids" => ["PID"], "private_host_context" => "must-not-propagate"}
          )

        put_config(
          refresh_store: refresh_store,
          sweep_interval_ms: 1_000,
          code_store: code_store,
          dpop_enabled: true,
          credential_configurations_supported: %{
            "PID" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"}
          },
          c_nonce_store: ensure_started(Attesto.CNonceStore.ETS),
          load_principal: fn subject -> {:ok, subject} end,
          build_credential: fn _subject, "PID", _holder ->
            {:ok, %{vct: "https://issuer.example/credentials/pid", claims: %{"given_name" => "Alice"}}}
          end,
          trusted_wallet_provider_jwks: %{"keys" => [public_jwk(provider)]}
        )

        {proof, _} = dpop_proof_and_jkt(jwk: dpop_key)

        initial =
          post_attested_token(
            %{
              "grant_type" => "authorization_code",
              "code" => Process.get(:auth_code),
              "code_verifier" => @code_verifier,
              "redirect_uri" => @redirect_uri
            },
            provider,
            instance,
            proof
          )

        assert initial.status == 200
        token = body(initial)["refresh_token"]
        assert {:ok, stored} = refresh_store.get(Attesto.Secret.hash(token))
        assert stored.data.attestation_jkt == instance_jkt
        assert stored.data.dpop_jkt == nil
        assert stored.data.claims["credential_configuration_ids"] == ["PID"]
        refute Map.has_key?(stored.data.claims, "private_host_context")

        # A new valid attestation for the same OAuth client, using the SAME DPoP
        # key, cannot redeem this instance's refresh token or consume the parent.
        {proof, _} = dpop_proof_and_jkt(jwk: dpop_key)
        changed_instance = JOSE.JWK.generate_key({:ec, "P-256"})

        denied =
          post_attested_token(
            %{"grant_type" => "refresh_token", "refresh_token" => token},
            provider,
            changed_instance,
            proof
          )

        assert denied.status == 400
        assert body(denied)["error"] == "invalid_grant"
        assert {:ok, %{consumed: false}} = refresh_store.get(Attesto.Secret.hash(token))

        # The separate DPoP key may rotate: client authentication is still proved
        # by the originally attested Client Instance Key.
        next_dpop_key = JOSE.JWK.generate_key({:ec, "P-256"})
        {proof, next_dpop_jkt} = dpop_proof_and_jkt(jwk: next_dpop_key)

        rotated =
          post_attested_token(%{"grant_type" => "refresh_token", "refresh_token" => token}, provider, instance, proof)

        assert rotated.status == 200
        successor = body(rotated)["refresh_token"]
        rotated_claims = peek_claims(body(rotated)["access_token"])
        assert rotated_claims["cnf"]["jkt"] == next_dpop_jkt
        assert rotated_claims["credential_configuration_ids"] == ["PID"]
        refute Map.has_key?(rotated_claims, "attesto_phoenix.credential_scope_bindings")
        assert [%{"credential_identifiers" => ["PID"]}] = body(rotated)["authorization_details"]
        assert {:ok, child} = refresh_store.get(Attesto.Secret.hash(successor))
        assert child.data.attestation_jkt == instance_jkt
        assert child.data.claims["credential_configuration_ids"] == ["PID"]

        credential = post_refreshed_credential(body(rotated)["access_token"], next_dpop_key, "PID")
        assert credential.status == 200
        assert [%{"credential" => signed}] = body(credential)["credentials"]
        assert is_binary(signed) and signed != ""

        {proof, _} = dpop_proof_and_jkt(jwk: next_dpop_key)

        retry =
          post_attested_token(%{"grant_type" => "refresh_token", "refresh_token" => token}, provider, instance, proof)

        assert retry.status == 200
        assert body(retry)["refresh_token"] == successor
        assert peek_claims(body(retry)["access_token"])["credential_configuration_ids"] == ["PID"]

        {proof, _} = dpop_proof_and_jkt(jwk: dpop_key)

        denied_child =
          post_attested_token(
            %{"grant_type" => "refresh_token", "refresh_token" => successor},
            provider,
            changed_instance,
            proof
          )

        assert denied_child.status == 400
        assert body(denied_child)["error"] == "invalid_grant"
      end
    end

    for {backend, label} <- [{Attesto.RefreshStore.ETS, "ETS"}, {EctoRefreshStore, "Postgres"}] do
      @tag ecto: backend == EctoRefreshStore
      @tag registered_auth_method: :client_secret_basic
      test "#{label} credential refresh narrows only the access token for scope and request details" do
        enable_minting()
        refresh_store = attested_refresh_store(unquote(backend))
        key = JOSE.JWK.generate_key({:ec, "P-256"})

        code_store =
          start_unbound_confidential_code_store("oc_sub-1", ["read", "offline_access"],
            code_challenge: @code_challenge,
            code_challenge_method: "S256",
            family_id: "credential-origin",
            claims: %{
              "credential_configuration_ids" => ["ScopeOnly", "Explicit", "ExplicitOther"],
              "attesto_phoenix.credential_authorization_details_ids" => ["Explicit", "ExplicitOther"]
            }
          )

        put_config(
          code_store: code_store,
          refresh_store: refresh_store,
          sweep_interval_ms: 1_000,
          dpop_enabled: true,
          authorization_grant_id_claim: @authorization_grant_id_claim,
          credential_configurations_supported: %{
            "ScopeOnly" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"},
            "Explicit" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"},
            "ExplicitOther" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"},
            "Ungrant" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"}
          },
          c_nonce_store: ensure_started(Attesto.CNonceStore.ETS),
          load_principal: fn subject -> {:ok, subject} end,
          build_credential: fn _subject, id, _holder ->
            {:ok, %{vct: "https://issuer.example/credentials/pid", claims: %{"configuration" => id}}}
          end
        )

        initial = post_dpop_confidential_auth_code(dpop_proof(jwk: key))
        assert initial.status == 200
        token = body(initial)["refresh_token"]
        detail = %{"type" => "openid_credential", "credential_configuration_id" => "Explicit"}

        for invalid <- [
              JSON.encode!([%{detail | "credential_configuration_id" => "Ungrant"}]),
              JSON.encode!([%{detail | "credential_configuration_id" => "ScopeOnly"}]),
              JSON.encode!([Map.put(detail, "credential_identifiers", ["Ungrant"])]),
              JSON.encode!([Map.put(detail, "claims", %{"select" => "ignored"})]),
              "malformed"
            ] do
          denied =
            post_dpop_confidential_refresh(token, dpop_proof(jwk: key), %{
              "scope" => "offline_access",
              "authorization_details" => invalid
            })

          assert denied.status == 400
          assert body(denied)["error"] == "invalid_authorization_details"
          assert {:ok, %{consumed: false}} = refresh_store.get(Attesto.Secret.hash(token))
        end

        # RAR authorized this ID independently of its advertised scope. The
        # request removes that scope and therefore removes only the scope ID.
        params = %{"scope" => "offline_access", "authorization_details" => JSON.encode!([detail])}
        rotated = post_dpop_confidential_refresh(token, dpop_proof(jwk: key), params)
        assert rotated.status == 200
        claims = peek_claims(body(rotated)["access_token"])
        assert claims["scope"] == "offline_access"
        assert claims["credential_configuration_ids"] == ["Explicit"]
        assert claims[@authorization_grant_id_claim] == "credential-origin"
        assert [%{"credential_configuration_id" => "Explicit"}] = body(rotated)["authorization_details"]

        credential = post_refreshed_credential(body(rotated)["access_token"], key, "Explicit")
        assert credential.status == 200
        denied_credential = post_refreshed_credential(body(rotated)["access_token"], key, "ScopeOnly")
        assert denied_credential.status == 400
        assert body(denied_credential)["error"] == "unknown_credential_identifier"

        retry = post_dpop_confidential_refresh(token, dpop_proof(jwk: key), params)
        assert retry.status == 200
        assert body(retry)["refresh_token"] == body(rotated)["refresh_token"]
        assert peek_claims(body(retry)["access_token"])["credential_configuration_ids"] == ["Explicit"]

        # RFC 6749 §6: the rotated refresh token keeps the presented token's
        # scope, and RFC 9396 §6.1 leaves the user's authorization unchanged by
        # a token-request subset, so the stored grant is the original one.
        successor = body(rotated)["refresh_token"]
        assert {:ok, %{data: stored}} = refresh_store.get(Attesto.Secret.hash(successor))
        assert stored.scope == ["read", "offline_access"]
        assert stored.claims["credential_configuration_ids"] == ["ScopeOnly", "Explicit", "ExplicitOther"]

        escalation = post_dpop_confidential_refresh(successor, dpop_proof(jwk: key), %{"scope" => "read admin"})
        assert escalation.status == 400
        assert body(escalation)["error"] == "invalid_scope"
        assert {:ok, %{consumed: false}} = refresh_store.get(Attesto.Secret.hash(successor))

        next = post_dpop_confidential_refresh(successor, dpop_proof(jwk: key), %{"scope" => "offline_access"})
        assert next.status == 200
        # Both explicit rights remain, while the scope-bound right follows the
        # access token's narrowed scope.
        assert peek_claims(body(next)["access_token"])["credential_configuration_ids"] == ["Explicit", "ExplicitOther"]

        # A later refresh obtains the full original scope, and with it the
        # scope-bound credential, again.
        full_scope = %{"scope" => "read offline_access"}
        full = post_dpop_confidential_refresh(body(next)["refresh_token"], dpop_proof(jwk: key), full_scope)
        assert full.status == 200
        full_claims = peek_claims(body(full)["access_token"])
        assert full_claims["scope"] == "read offline_access"
        assert full_claims["credential_configuration_ids"] == ["ScopeOnly", "Explicit", "ExplicitOther"]

        credential = post_refreshed_credential(body(full)["access_token"], key, "ScopeOnly")
        assert credential.status == 200
      end
    end

    test "no refresh token without a configured :refresh_store" do
      enable_minting()

      conn =
        post_token(%{
          "grant_type" => "client_credentials",
          "client_id" => "confidential-1",
          "client_secret" => "s3cr3t",
          "scope" => "read offline_access"
        })

      # client_credentials never issues a refresh token; this also confirms
      # the access-token path is unaffected.
      assert conn.status == 200
      refute Map.has_key?(body(conn), "refresh_token")
    end

    test "issues a refresh token on authorization_code when offline_access is granted" do
      enable_minting()
      start_refresh_store()
      code_store = start_code_store("oc_sub-1", ["read", "offline_access"])

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store
      )

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      assert is_binary(body(conn)["refresh_token"])
    end

    @tag registered_auth_method: :client_secret_basic
    test "a confidential authorization-code DPoP proof does not pin the refresh token" do
      enable_minting()
      refresh_store = start_refresh_store()

      code_store =
        start_unbound_confidential_code_store("oc_sub-1", ["openid", "offline_access"],
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        )

      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)

      put_config(
        refresh_store: refresh_store,
        code_store: code_store,
        dpop_enabled: true,
        require_pkce: false
      )

      initial = post_dpop_confidential_auth_code(initial_proof)
      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert is_binary(refresh_token)

      assert {:ok, stored} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert stored.data.dpop_jkt == nil

      {wrong_proof, wrong_jkt} = dpop_proof_and_jkt([])
      wrong_key = post_dpop_confidential_refresh(refresh_token, wrong_proof)
      assert wrong_key.status == 200
      assert wrong_jkt != initial_jkt
      assert peek_claims(body(wrong_key)["access_token"])["cnf"]["jkt"] == wrong_jkt
    end

    test "a token-request resource subset audiences the access token while the refresh token keeps the grant" do
      enable_minting()
      start_refresh_store()
      resources = ["https://api.example/a", "https://api.example/b"]

      code_store = start_code_store("oc_sub-1", ["read", "offline_access"], resource: resources)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store
      )

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => "public-1",
          "code" => Process.get(:auth_code),
          "code_verifier" => @code_verifier,
          "redirect_uri" => @redirect_uri,
          "resource" => "https://api.example/a"
        })

      assert conn.status == 200
      assert peek_claims(body(conn)["access_token"])["aud"] == "https://api.example/a"

      # RFC 8707 §2.2: any refresh token returned is bound to the full original
      # grant, so a later refresh may audience a token to either resource.
      refresh_token = body(conn)["refresh_token"]
      assert {:ok, refresh} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert refresh.data.resource == resources

      other =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => refresh_token,
          "resource" => "https://api.example/b"
        })

      assert other.status == 200
      assert peek_claims(body(other)["access_token"])["aud"] == "https://api.example/b"

      full =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => body(other)["refresh_token"]
        })

      assert full.status == 200
      assert peek_claims(body(full)["access_token"])["aud"] == resources
    end

    test "a code bound to a defaulted resource audiences access and refreshed tokens without a token-request resource" do
      # The authorization endpoint binds a `:default_resources_for` choice to the
      # code exactly as it binds a requested `resource`; a client that never sends
      # `resource` (RFC 8707) still gets that audience at redemption and refresh.
      enable_minting()
      start_refresh_store()
      resource = "https://api.example/mcp/reports"

      code_store = start_code_store("oc_sub-1", ["read", "offline_access"], resource: [resource])
      put_config(refresh_store: Attesto.RefreshStore.ETS, code_store: code_store)

      conn = post_auth_code()

      assert conn.status == 200
      assert peek_claims(body(conn)["access_token"])["aud"] == resource

      refreshed =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => body(conn)["refresh_token"]
        })

      assert refreshed.status == 200
      assert peek_claims(body(refreshed)["access_token"])["aud"] == resource
    end

    test "no refresh token when offline_access is absent and no host gate is set" do
      enable_minting()
      start_refresh_store()
      code_store = start_code_store("oc_sub-1", ["read"])

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store
      )

      conn = post_auth_code()

      assert conn.status == 200
      refute Map.has_key?(body(conn), "refresh_token")
    end

    test "an :issue_refresh_token? host gate overrides the offline_access default" do
      enable_minting()
      start_refresh_store()
      code_store = start_code_store("oc_sub-1", ["read"])

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        issue_refresh_token?: fn _client, _scope -> true end
      )

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["refresh_token"])
    end

    @tag registered_auth_method: :private_key_jwt
    test "confidential private_key_jwt DPoP refresh accepts a newly rotated proof key" do
      enable_minting()
      start_refresh_store()
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}

      initial_code_store =
        start_unbound_confidential_code_store("oc_sub-1", ["openid", "offline_access"],
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        )

      {initial_proof, initial_jkt} = dpop_proof_and_jkt([])

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: initial_code_store,
        client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
        dpop_enabled: true,
        require_pkce: false
      )

      initial = post_dpop_private_key_jwt_auth_code(initial_proof, client_key)

      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert is_binary(refresh_token)
      assert {:ok, stored} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert stored.data.dpop_jkt == nil

      {rotated_proof, rotated_jkt} = dpop_proof_and_jkt([])
      rotated = post_dpop_private_key_jwt_refresh(refresh_token, rotated_proof, client_key)

      assert rotated.status == 200
      assert rotated_jkt != initial_jkt
      assert peek_claims(body(rotated)["access_token"])["cnf"]["jkt"] == rotated_jkt
    end

    @tag registered_auth_method: :client_secret_basic
    test "a confidential DPoP-bound authorization code issues an unbound refresh token" do
      enable_minting()
      start_refresh_store()
      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)

      code_store =
        start_dpop_confidential_code_store("oc_sub-1", ["openid", "offline_access"], initial_jkt)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        dpop_enabled: true,
        require_pkce: false
      )

      initial = post_dpop_confidential_auth_code(initial_proof)

      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert is_binary(refresh_token)
      assert {:ok, stored} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert stored.data.dpop_jkt == nil

      {rotated_proof, rotated_jkt} = dpop_proof_and_jkt([])
      rotated = post_dpop_confidential_refresh(refresh_token, rotated_proof)

      assert rotated.status == 200
      assert rotated_jkt != initial_jkt
      assert peek_claims(body(rotated)["access_token"])["cnf"]["jkt"] == rotated_jkt
    end

    @tag registered_auth_method: :client_secret_basic
    test "confidential DPoP refresh retry returns the same successor within configured grace" do
      enable_minting()
      start_refresh_store()
      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)

      code_store =
        start_unbound_confidential_code_store(
          "oc_sub-1",
          ["openid", "offline_access"],
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        )

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        dpop_enabled: true,
        require_pkce: false,
        refresh_token_rotation_grace_seconds: 60
      )

      initial = post_dpop_confidential_auth_code(initial_proof)

      assert initial.status == 200
      old_refresh_token = body(initial)["refresh_token"]
      assert is_binary(old_refresh_token)

      {first_proof, _first_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)
      first = post_dpop_confidential_refresh(old_refresh_token, first_proof)

      assert first.status == 200
      successor = body(first)["refresh_token"]
      assert is_binary(successor)

      # Confidential refresh rotation is client-bound, not proof-key-bound;
      # retrying the same parent with a newly rotated DPoP key remains the
      # idempotent retry for the same successor.
      {retry_proof, retry_jkt} = dpop_proof_and_jkt([])
      retry = post_dpop_confidential_refresh(old_refresh_token, retry_proof)

      assert retry.status == 200
      assert body(retry)["refresh_token"] == successor
      assert retry_jkt != initial_jkt
      assert peek_claims(body(retry)["access_token"])["cnf"]["jkt"] == retry_jkt
    end

    @tag registered_auth_method: :client_secret_basic
    test "confidential DPoP refresh without proof returns standard OAuth invalid_request" do
      enable_minting()
      start_refresh_store()
      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)

      code_store =
        start_dpop_confidential_code_store("oc_sub-1", ["openid", "offline_access"], initial_jkt)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        dpop_enabled: true,
        require_pkce: false,
        client_requires_dpop?: fn _client -> true end
      )

      initial = post_dpop_confidential_auth_code(initial_proof)

      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert is_binary(refresh_token)

      conn =
        post_token_with_basic_auth(%{
          "grant_type" => "refresh_token",
          "refresh_token" => refresh_token,
          "scope" => "openid offline_access"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_request"
      assert body(conn)["error_description"] =~ "DPoP"
    end

    @tag registered_auth_method: :client_secret_basic
    test "configured zero refresh rotation grace treats immediate retry as reuse" do
      enable_minting()
      start_refresh_store()
      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)

      code_store =
        start_dpop_confidential_code_store("oc_sub-1", ["openid", "offline_access"], initial_jkt)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        dpop_enabled: true,
        require_pkce: false,
        refresh_token_rotation_grace_seconds: 0
      )

      initial = post_dpop_confidential_auth_code(initial_proof)

      assert initial.status == 200
      old_refresh_token = body(initial)["refresh_token"]
      assert is_binary(old_refresh_token)

      {first_proof, _first_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)
      first = post_dpop_confidential_refresh(old_refresh_token, first_proof)

      assert first.status == 200

      {retry_proof, _retry_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)
      retry = post_dpop_confidential_refresh(old_refresh_token, retry_proof)

      assert retry.status == 400
      assert body(retry)["error"] == "invalid_grant"
    end

    test "public DPoP refresh rotation still requires the original proof key" do
      enable_minting()
      start_refresh_store()
      initial_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
      {initial_proof, initial_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)
      code_store = start_dpop_code_store("oc_sub-1", ["openid", "offline_access"], initial_jkt)

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store,
        dpop_enabled: true
      )

      initial =
        post_dpop_auth_code(
          %{
            "client_id" => "public-1",
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          },
          initial_proof
        )

      assert initial.status == 200
      refresh_token = body(initial)["refresh_token"]
      assert is_binary(refresh_token)

      {wrong_proof, _wrong_jkt} = dpop_proof_and_jkt([])
      rotated = post_dpop_public_refresh(refresh_token, wrong_proof)

      assert rotated.status == 400
      assert body(rotated)["error"] == "invalid_grant"

      {matching_proof, matching_jkt} = dpop_proof_and_jkt(jwk: initial_jwk)
      matching = post_dpop_public_refresh(refresh_token, matching_proof)

      assert matching.status == 200
      assert matching_jkt == initial_jkt
      assert peek_claims(body(matching)["access_token"])["cnf"]["jkt"] == initial_jkt
    end
  end

  # OAuth 2.0 Security BCP §4.13 / RFC 6749 §4.1.2: re-presenting an
  # already-redeemed authorization code is the reuse attack signal. The server
  # MUST reject a replayed code with invalid_grant (no oracle). Attesto 2.0
  # owns refresh-family identifiers independently from authorization-code
  # provenance, so the code's family marker must never be passed as public
  # refresh issuance state.
  describe "authorization-code reuse detection (OAuth 2.0 Security BCP §4.13)" do
    test "non-matching finalized presentations preserve tokens and emit the same refusal" do
      enable_minting()
      start_refresh_store()
      store = start_family_code_store(["offline_access"], "provenance")
      put_config(refresh_store: Attesto.RefreshStore.ETS, code_store: store)
      first = post_auth_code()
      assert first.status == 200
      token = body(first)["access_token"]
      refresh = body(first)["refresh_token"]
      capture_events()

      params = %{
        "grant_type" => "authorization_code",
        "client_id" => "public-1",
        "code" => Process.get(:auth_code),
        "code_verifier" => @code_verifier,
        "redirect_uri" => @redirect_uri
      }

      for overrides <- [
            %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"},
            %{"redirect_uri" => "https://other.example/cb"},
            %{"code_verifier" => String.duplicate("x", 43)}
          ] do
        refused = post_token(Map.merge(params, overrides))
        assert refused.status == 400

        assert body(refused) == %{
                 "error" => "invalid_grant",
                 "error_description" => "authorization grant is invalid or expired"
               }

        assert_receive {:event, %AttestoPhoenix.Event{name: :token_denied}}
        refute store.access_token_revoked?(peek_claims(token)["jti"])
        assert {:ok, _} = Attesto.Token.verify(id_token_config(), token)
      end

      assert {:ok, _} = Attesto.RefreshToken.rotate(Attesto.RefreshStore.ETS, refresh, client_id: "public-1")
    end

    test "reusing a code revokes the descendant family and returns invalid_grant" do
      enable_minting()
      start_refresh_store()
      # The code carries "fam-reuse" as its authorization provenance marker.
      # Attesto.RefreshToken.issue/3 generates the independent internal family.
      code_store = start_family_code_store(["offline_access"], "fam-reuse")

      put_config(
        refresh_store: Attesto.RefreshStore.ETS,
        code_store: code_store
      )

      # First redemption succeeds and hands back a refresh token in a fresh
      # Attesto-managed family.
      first = post_auth_code()
      assert first.status == 200
      refresh_token = body(first)["refresh_token"]
      assert is_binary(refresh_token)

      # Sanity: the issued token is live in its generated family before replay.
      assert {:ok, %{family_id: refresh_family}} =
               Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))

      refute refresh_family == "fam-reuse"

      access_token = body(first)["access_token"]
      jti = peek_claims(access_token)["jti"]

      # The replay marker must bind to the family returned by RefreshToken.issue/3,
      # not the authorization provenance family carried by the code.
      assert {:ok, %{redemption: %{family_id: ^refresh_family}}} =
               ReuseCodeStore.read(Attesto.Secret.hash(Process.get(:auth_code)))

      # Second redemption of the SAME code is reuse: invalid_grant on the wire.
      second = post_auth_code()
      assert second.status == 400
      assert body(second)["error"] == "invalid_grant"

      # The replay marker binds to the generated family, so the family itself
      # and its indexed access descendants are revoked rather than the code's
      # provenance ID.
      assert :error = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
      assert code_store.access_token_revoked?(jti)
    end

    test "a store without required token linkage is refused" do
      assert_raise ArgumentError, ~r/record_access_token_for_code\/3/, fn ->
        Attesto.CodeStore.validate!(LegacyReuseCodeStore)
      end
    end

    @tag :ecto
    test "Ecto replay containment binds the issued family and revokes its access token" do
      enable_minting()

      code_store =
        start_ecto_code_store("oc_sub-1", ["read", "offline_access"], family_id: "fam-provenance")

      put_config(
        refresh_store: EctoRefreshStore,
        sweep_interval_ms: 1_000,
        code_store: code_store
      )

      first = post_auth_code()
      assert first.status == 200
      first_body = body(first)
      access_token = first_body["access_token"]
      jti = peek_claims(access_token)["jti"]

      assert {:ok, %{family_id: refresh_family}} =
               EctoRefreshStore.get(Attesto.Secret.hash(first_body["refresh_token"]))

      code_hash = Attesto.Secret.hash(Process.get(:auth_code))
      row = AttestoPhoenix.TestRepo.get_by!(Authorization, code_hash: code_hash)
      assert row.family_id == refresh_family
      assert row.consumed_success
      assert row.access_token_jti == jti
      refute EctoCodeStore.access_token_revoked?(jti)

      second = post_auth_code()
      assert second.status == 400
      assert body(second)["error"] == "invalid_grant"

      assert :error = EctoRefreshStore.get(Attesto.Secret.hash(first_body["refresh_token"]))
      assert EctoCodeStore.access_token_revoked?(jti)
    end

    @tag :ecto
    test "Ecto replay containment also revokes access tokens minted by refresh" do
      enable_minting()

      code_store =
        start_ecto_code_store("oc_sub-1", ["read", "offline_access"], family_id: "fam-provenance")

      put_config(refresh_store: EctoRefreshStore, sweep_interval_ms: 1_000, code_store: code_store)

      first = post_auth_code()
      assert first.status == 200
      first_jti = peek_claims(body(first)["access_token"])["jti"]

      refreshed =
        post_token(%{
          "grant_type" => "refresh_token",
          "client_id" => "public-1",
          "refresh_token" => body(first)["refresh_token"]
        })

      assert refreshed.status == 200
      refreshed_jti = peek_claims(body(refreshed)["access_token"])["jti"]
      refute EctoCodeStore.access_token_revoked?(refreshed_jti)

      assert post_auth_code().status == 400
      assert EctoCodeStore.access_token_revoked?(first_jti)
      assert EctoCodeStore.access_token_revoked?(refreshed_jti)
    end

    @tag :ecto
    test "Ecto no-refresh replay clears provenance and revokes only the code-linked access token" do
      enable_minting()
      Application.put_env(:attesto_phoenix, :test_revoke_family_pid, self())
      on_exit(fn -> Application.delete_env(:attesto_phoenix, :test_revoke_family_pid) end)

      code_store = start_ecto_code_store("oc_sub-1", ["read"], family_id: "fam-provenance")

      put_config(
        refresh_store: RecordingRevokeStore,
        code_store: code_store,
        issue_refresh_token?: fn _client, _scope -> false end
      )

      first = post_auth_code()
      assert first.status == 200
      first_body = body(first)
      refute Map.has_key?(first_body, "refresh_token")
      jti = peek_claims(first_body["access_token"])["jti"]

      code_hash = Attesto.Secret.hash(Process.get(:auth_code))
      row = AttestoPhoenix.TestRepo.get_by!(Authorization, code_hash: code_hash)
      assert is_nil(row.family_id)
      assert row.consumed_success
      assert row.access_token_jti == jti

      replay = post_auth_code()
      assert replay.status == 400
      assert body(replay)["error"] == "invalid_grant"
      assert EctoCodeStore.access_token_revoked?(jti)
      refute_receive {:revoke_family, _provenance_family}, 100
    end

    @tag :ecto
    test "Ecto replay of a legacy no-JTI row stays invalid_grant without a 500 or family revoke" do
      enable_minting()
      Application.put_env(:attesto_phoenix, :test_revoke_family_pid, self())
      on_exit(fn -> Application.delete_env(:attesto_phoenix, :test_revoke_family_pid) end)

      code_store = start_ecto_code_store("oc_sub-1", ["read"], family_id: nil)
      put_config(code_store: code_store, refresh_store: RecordingRevokeStore)

      code = Process.get(:auth_code)
      code_hash = Attesto.Secret.hash(code)

      assert {:ok, _grant} =
               Attesto.AuthorizationCode.redeem(
                 code_store,
                 code,
                 %{client_id: "public-1", redirect_uri: @redirect_uri, code_verifier: @code_verifier}
               )

      # Model the successful 2.14.x consumed marker: no provenance family and
      # no access-token JTI were persisted.
      assert {:ok, _} =
               EctoCodeStore.finish(code_hash, %{family_id: nil, subject: "oc_sub-1", replay_retain_until: nil})

      replay = post_auth_code()

      assert replay.status == 400
      assert body(replay)["error"] == "invalid_grant"
      refute_receive {:revoke_family, _family_id}, 100

      row = AttestoPhoenix.TestRepo.get_by!(Authorization, code_hash: code_hash)
      assert is_nil(row.family_id)
      assert is_nil(row.access_token_jti)
      assert %DateTime{} = row.access_token_revoked_at
    end

    test "reuse with no :refresh_store configured still fails closed with invalid_grant" do
      enable_minting()
      # No refresh store: the grant minted no family, so there is nothing to
      # revoke, but the replay must still be rejected (single-use + reuse
      # tombstone in the code store).
      code_store = start_family_code_store(["read"], "fam-orphan")
      put_config(code_store: code_store)

      first = post_auth_code()
      assert first.status == 200
      first_body = body(first)
      refute Map.has_key?(first_body, "refresh_token")
      jti = peek_claims(first_body["access_token"])["jti"]
      refute code_store.access_token_revoked?(jti)

      second = post_auth_code()
      assert second.status == 400
      assert body(second)["error"] == "invalid_grant"
      assert code_store.access_token_revoked?(jti)
    end

    test "reusing a code revokes the access token issued by the first redemption" do
      enable_minting()
      code_store = start_family_code_store(["openid"], "fam-access")
      put_config(code_store: code_store)

      first = post_auth_code()
      assert first.status == 200
      access_token = body(first)["access_token"]
      jti = peek_claims(access_token)["jti"]
      refute code_store.access_token_revoked?(jti)

      second = post_auth_code()
      assert second.status == 400
      assert body(second)["error"] == "invalid_grant"

      assert code_store.access_token_revoked?(jti)
    end
  end

  # OpenID Connect Core §3.1.3.3: an authorization-code grant whose granted
  # scope contains `openid` additionally returns an ID Token in the token
  # response; a non-openid grant returns the access token alone.
  describe "OpenID Connect ID Token issuance (OIDC Core §3.1.3.3)" do
    test "openid scope yields an id_token with aud=client_id and the request nonce" do
      enable_minting()
      code_store = start_openid_code_store(["openid", "read"], %{"nonce" => "n-0S6_WzA2Mj"})
      put_config(code_store: code_store)

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      assert is_binary(body(conn)["id_token"])

      # OIDC Core §3.1.3.7: the ID Token verifies under the same keystore,
      # its `aud` is the OAuth client_id, and the Authentication Request
      # nonce round-trips into the `nonce` claim (item 11).
      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"],
          client_id: "public-1",
          nonce: "n-0S6_WzA2Mj"
        )

      assert claims["aud"] == "public-1"
      assert claims["sub"] == "oc_sub-1"
      assert claims["nonce"] == "n-0S6_WzA2Mj"
      # OIDC Core §3.1.3.6 / §3.3.2.11: the access-token and code hashes are
      # present when the exchange supplies the artifacts to bind.
      assert is_binary(claims["at_hash"])
      assert is_binary(claims["c_hash"])
      # Defaults: a one-hour lifetime and no `azp`.
      assert claims["exp"] - claims["iat"] == 3600
      refute Map.has_key?(claims, "azp")
    end

    test "token_issued carries the resource owner for an authorization_code grant" do
      capture_events()
      enable_minting()
      code_store = start_openid_code_store(["openid"], %{"nonce" => "n-evt"})
      put_config(code_store: code_store)

      conn = post_auth_code()

      assert conn.status == 200

      assert_receive {:event,
                      %AttestoPhoenix.Event{
                        name: :token_issued,
                        grant_type: "authorization_code",
                        subject: "oc_sub-1"
                      }}
    end

    test ":id_token_ttl sets the ID Token lifetime" do
      enable_minting()
      code_store = start_openid_code_store(["openid"], %{"nonce" => "n-ttl"})
      put_config(code_store: code_store, id_token_ttl: 300)

      conn = post_auth_code()

      assert conn.status == 200

      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"], client_id: "public-1", nonce: "n-ttl")

      assert claims["exp"] - claims["iat"] == 300
    end

    test "id_token_azp: :always stamps azp with the client the ID Token is issued to" do
      enable_minting()
      code_store = start_openid_code_store(["openid"], %{"nonce" => "n-azp"})
      put_config(code_store: code_store, id_token_azp: :always)

      conn = post_auth_code()

      assert conn.status == 200

      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"], client_id: "public-1", nonce: "n-azp")

      assert claims["azp"] == "public-1"
      assert claims["aud"] == "public-1"
    end

    test "records a logout session at ID-Token mint for a front-channel-capable client" do
      enable_minting()
      Application.put_env(:attesto_phoenix, :test_logout_record_pid, self())
      on_exit(fn -> Application.delete_env(:attesto_phoenix, :test_logout_record_pid) end)

      openid_code_store = start_openid_code_store(["openid"], %{"nonce" => "n-1", "sid" => "sess-fc-1"})

      put_config(
        code_store: openid_code_store,
        logout: [enabled: true],
        terminate_session: fn conn, _ctx -> {:ok, conn} end,
        logout_session_store: RecordingLogoutStore,
        client_frontchannel_logout_uri: fn _client -> "https://rp.example/fc" end,
        client_frontchannel_logout_session_required: fn _client -> true end
      )

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["id_token"])

      assert_received {:logout_recorded, entry}
      assert entry.sid == "sess-fc-1"
      assert entry.client_id == "public-1"
      assert entry.frontchannel_logout_uri == "https://rp.example/fc"
      assert entry.frontchannel_session_required == true
      assert entry.backchannel_logout_uri == nil
    end

    test "records nothing for a client with neither logout URI" do
      enable_minting()
      Application.put_env(:attesto_phoenix, :test_logout_record_pid, self())
      on_exit(fn -> Application.delete_env(:attesto_phoenix, :test_logout_record_pid) end)

      openid_code_store = start_openid_code_store(["openid"], %{"nonce" => "n-1", "sid" => "sess-fc-2"})

      put_config(
        code_store: openid_code_store,
        logout: [enabled: true],
        terminate_session: fn conn, _ctx -> {:ok, conn} end,
        logout_session_store: RecordingLogoutStore
      )

      conn = post_auth_code()

      assert conn.status == 200
      refute_received {:logout_recorded, _entry}
    end

    test "logs a logout-store refusal while preserving successful token issuance" do
      enable_minting()
      openid_code_store = start_openid_code_store(["openid"], %{"nonce" => "n-1", "sid" => "sess-refused"})

      put_config(
        code_store: openid_code_store,
        logout: [enabled: true],
        terminate_session: fn conn, _ctx -> {:ok, conn} end,
        logout_session_store: RefusingLogoutStore,
        client_frontchannel_logout_uri: fn _client -> "https://rp.example/fc" end
      )

      log =
        capture_log(fn ->
          conn = post_auth_code()
          assert conn.status == 200
          assert is_binary(body(conn)["id_token"])
        end)

      assert log =~ "logout session record failed: store violated its return contract"
    end

    test "carries auth_time/acr/amr from the code's claims into the id_token" do
      enable_minting()

      code_store =
        start_openid_code_store(
          ["openid"],
          %{
            "auth_time" => 1_700_000_000,
            "acr" => "urn:mace:incommon:iap:silver",
            "amr" => ["pwd", "otp"]
          }
        )

      put_config(code_store: code_store)

      conn = post_auth_code()

      assert conn.status == 200

      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"], client_id: "public-1")

      assert claims["auth_time"] == 1_700_000_000
      assert claims["acr"] == "urn:mace:incommon:iap:silver"
      assert claims["amr"] == ["pwd", "otp"]
    end

    test "a non-openid authorization_code grant returns no id_token" do
      enable_minting()
      code_store = start_openid_code_store(["read"], %{})
      put_config(code_store: code_store)

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      refute Map.has_key?(body(conn), "id_token")
    end

    test "openid + offline_access returns both an id_token and a refresh token" do
      enable_minting()
      start_refresh_store()
      code_store = start_openid_code_store(["openid", "offline_access"], %{"nonce" => "n-xyz"})

      put_config(
        code_store: code_store,
        refresh_store: Attesto.RefreshStore.ETS
      )

      conn = post_auth_code()

      assert conn.status == 200
      assert is_binary(body(conn)["id_token"])
      assert is_binary(body(conn)["refresh_token"])
    end

    # OIDC Core §5.4 / §5.5: host-sourced ID Token claims and claims-param-
    # requested claims are carried into the ID Token via the
    # `:build_id_token_claims` callback, while the standard protocol claims win.
    test "carries host id_token and claims-param-requested claims into the id_token" do
      enable_minting()

      code_store =
        start_openid_code_store(["openid"], %{"claims" => %{"id_token" => %{"name" => nil}}})

      put_config(
        code_store: code_store,
        # The host's claim source: a fixed email plus any top-level claim the
        # OIDC `claims` request parameter asked for under `id_token`.
        build_id_token_claims: fn _client, subject, _scope, requested ->
          base = %{"email" => "#{subject}@example.test"}

          extra =
            case requested do
              %{"id_token" => members} when is_map(members) ->
                Map.new(members, fn {name, _spec} -> {name, "claim-#{name}"} end)

              _ ->
                %{}
            end

          Map.merge(base, extra)
        end
      )

      conn = post_auth_code()
      assert conn.status == 200
      access_claims = peek_claims(body(conn)["access_token"])
      assert access_claims["claims"] == %{"id_token" => %{"name" => nil}}

      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"], client_id: "public-1")

      # From the host's base userinfo claims.
      assert claims["email"] == "oc_sub-1@example.test"
      # From the OIDC claims request parameter the host honoured.
      assert claims["name"] == "claim-name"
      # OIDC Core §2: the host cannot override standard protocol claims.
      assert claims["sub"] == "oc_sub-1"
      assert claims["aud"] == "public-1"
    end

    test "an id_token carries no extra claims when no :build_id_token_claims is configured" do
      enable_minting()
      code_store = start_openid_code_store(["openid"], %{})
      put_config(code_store: code_store)

      conn = post_auth_code()
      assert conn.status == 200

      {:ok, claims} =
        Attesto.IDToken.verify(id_token_config(), body(conn)["id_token"], client_id: "public-1")

      refute Map.has_key?(claims, "email")
    end
  end

  # ── Client ID Metadata Documents - CIMD (draft-ietf-oauth-client-id-metadata-document-03) ──
  #
  # The token endpoint resolves a CIMD `client_id` URL through the configured
  # fetcher + cache (a STUB fetcher serving a canned document, the per-node ETS
  # cache) instead of the host `:load_client` registry. A CIMD client carries no
  # symmetric secret, so it authenticates only as a public client (`none` + PKCE)
  # or with `private_key_jwt` keyed by the document's `jwks`; `client_secret_*`
  # is refused. Each test confirms that authentication succeeds (the request gets
  # past client-auth and is only rejected on the unsupported grant type) or, for
  # the secret path, that it fails closed.
  describe "CIMD client authentication" do
    alias AttestoPhoenix.ClientIdMetadata.Cache.ETS, as: CimdETS

    @cimd_public_client_id "https://app.example/clients/public.json"
    @cimd_pkjwt_client_id "https://app.example/clients/pkjwt.json"

    defmodule CimdFetcher do
      @moduledoc false
      @behaviour AttestoPhoenix.ClientIdMetadata.Fetcher

      def script(url, doc) do
        body = JSON.encode!(Map.put(doc, "client_id", url))
        Agent.update(__MODULE__, &Map.put(&1, url, {:ok, %{body: body, cache_control: []}}))
      end

      def script_error(url, reason) do
        Agent.update(__MODULE__, &Map.put(&1, url, {:error, reason}))
      end

      @impl true
      def fetch(url, _opts) do
        case Agent.get(__MODULE__, &Map.get(&1, url)) do
          nil -> {:error, {:status, 404}}
          result -> result
        end
      end
    end

    setup do
      {:ok, _} =
        start_supervised(%{id: CimdFetcher, start: {Agent, :start_link, [fn -> %{} end, [name: CimdFetcher]]}})

      fc = start_supervised!({FlowControl, []})

      put_config(
        client_id_metadata: [
          enabled: true,
          fetcher: CimdFetcher,
          cache: CimdETS,
          flow_control_server: fc
        ]
      )

      :ok
    end

    @jwt_bearer "urn:ietf:params:oauth:grant-type:jwt-bearer"
    @id_jag_issuer "https://idp.example/organizations/a"
    @cimd_jwks_uri "https://app.example/clients/keys.json"

    test "accepts an ID-JAG after authenticating a CIMD client against its remote keys" do
      idp_key = enable_id_jag()
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      script_id_jag_client(client_key)

      conn = post_token(id_jag_params(idp_key, client_key, @cimd_pkjwt_client_id))
      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])
      refute Map.has_key?(body(conn), "refresh_token")

      conn = post_token(id_jag_params(idp_key, client_key, @cimd_public_client_id))
      assert body(conn)["error"] == "invalid_grant"
    end

    test "rejects a bad CIMD client assertion as invalid_client before checking the ID-JAG" do
      idp_key = enable_id_jag()
      script_id_jag_client(JOSE.JWK.generate_key({:ec, "P-256"}))

      wrong_key = JOSE.JWK.generate_key({:ec, "P-256"})
      conn = post_token(id_jag_params(idp_key, wrong_key, @cimd_pkjwt_client_id))
      assert body(conn)["error"] == "invalid_client"
      refute Map.has_key?(body(conn), "access_token")
    end

    test "requires an opt-in for a public CIMD client and still requires its exact assertion client ID" do
      idp_key = enable_id_jag()

      CimdFetcher.script(@cimd_public_client_id, %{
        "grant_types" => [@jwt_bearer],
        "token_endpoint_auth_method" => "none"
      })

      params = %{
        "grant_type" => @jwt_bearer,
        "client_id" => @cimd_public_client_id,
        "assertion" => id_jag(idp_key, @cimd_public_client_id)
      }

      assert body(post_token(params))["error"] == "invalid_client"

      idp_key = enable_id_jag(public_clients: :allow)
      conn = post_token(%{params | "assertion" => id_jag(idp_key, @cimd_public_client_id)})
      assert conn.status == 200
      assert is_binary(body(conn)["access_token"])

      denied = post_token(%{params | "assertion" => id_jag(idp_key, @cimd_pkjwt_client_id)})
      assert body(denied)["error"] == "invalid_grant"
    end

    test "keeps authenticated CIMD clients out of client credentials, token exchange and CIBA" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})

      grants = [
        "client_credentials",
        "urn:ietf:params:oauth:grant-type:token-exchange",
        "urn:openid:params:grant-type:ciba"
      ]

      script_id_jag_client(client_key, grants)
      put_config(grant_types_supported: grants)

      for grant <- grants do
        conn =
          post_token(%{
            "grant_type" => grant,
            "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion" => client_assertion(client_key, @cimd_pkjwt_client_id)
          })

        assert body(conn)["error"] == "invalid_client"
      end
    end

    defp enable_id_jag(opts \\ []) do
      idp_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(
        jwt_bearer: [enabled: true, issuers: %{@id_jag_issuer => [jwks: %{"keys" => [public_jwk(idp_key)]}]}] ++ opts,
        resolve_jwt_bearer_subject: fn claims -> {:ok, claims["sub"]} end,
        principal_kinds: [@client_kind],
        build_principal: fn client, subject, scope ->
          %{kind: "client", sub: subject, scopes: scope, claims: %{"client_id" => client["client_id"]}}
        end
      )

      idp_key
    end

    defp script_id_jag_client(key, grants \\ [@jwt_bearer]) do
      CimdFetcher.script(@cimd_pkjwt_client_id, %{
        "grant_types" => grants,
        "token_endpoint_auth_method" => "private_key_jwt",
        "jwks_uri" => @cimd_jwks_uri
      })

      CimdFetcher.script(@cimd_jwks_uri, %{"keys" => [public_jwk(key)]})
    end

    defp id_jag_params(idp_key, client_key, assert_client_id) do
      %{
        "grant_type" => @jwt_bearer,
        "client_id" => @cimd_pkjwt_client_id,
        "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion" => client_assertion(client_key, @cimd_pkjwt_client_id),
        "assertion" => id_jag(idp_key, assert_client_id)
      }
    end

    defp id_jag(key, client_id) do
      now = System.system_time(:second)

      sign_jwt(key, %{"alg" => "ES256", "kid" => JOSE.JWK.thumbprint(key), "typ" => "oauth-id-jag+jwt"}, %{
        "iss" => @id_jag_issuer,
        "sub" => "oc_member",
        "client_id" => client_id,
        "aud" => "https://issuer.example",
        "iat" => now,
        "exp" => now + 60,
        "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
      })
    end

    test "a CIMD document with an empty grant type is refused as an invalid client" do
      # A distinct URL: the failed resolution leaves a short fetch backoff for it.
      client_id = "https://app.example/clients/empty-grant-type.json"

      CimdFetcher.script(client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "none",
        "grant_types" => ["authorization_code", ""]
      })

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => client_id,
          "code" => "x",
          "code_verifier" => String.duplicate("a", 43),
          "redirect_uri" => "https://app.example/cb"
        })

      assert body(conn)["error"] == "invalid_client"
      refute Map.has_key?(body(conn), "access_token")
    end

    test "a CIMD public client (none + PKCE) authenticates, only the grant type is rejected" do
      CimdFetcher.script(@cimd_public_client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "none"
      })

      conn =
        post_token(%{"grant_type" => "unsupported", "client_id" => @cimd_public_client_id})

      # Authentication succeeded (the CIMD client is public by construction); the
      # request is only rejected downstream on the unsupported grant type. An
      # auth failure would have been invalid_client instead.
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "requires a CIMD client's declared private-key authentication" do
      doc_key = JOSE.JWK.generate_key({:ec, "P-256"})

      CimdFetcher.script(@cimd_pkjwt_client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "private_key_jwt",
        "jwks" => %{"keys" => [public_jwk(doc_key)]}
      })

      conn = post_token(%{"grant_type" => "unsupported", "client_id" => @cimd_pkjwt_client_id})
      assert body(conn)["error"] == "invalid_client"
    end

    test "a redirect-free CIMD none client cannot obtain client credentials tokens" do
      CimdFetcher.script(@cimd_public_client_id, %{
        "grant_types" => ["client_credentials"],
        "token_endpoint_auth_method" => "none"
      })

      conn = post_token(%{"grant_type" => "client_credentials", "client_id" => @cimd_public_client_id})
      assert body(conn)["error"] == "invalid_client"
      refute Map.has_key?(body(conn), "access_token")
    end

    test "a CIMD client authenticates via private_key_jwt keyed by the document's jwks" do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})

      CimdFetcher.script(@cimd_pkjwt_client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "private_key_jwt",
        "jwks" => %{"keys" => [public_jwk(client_key)]}
      })

      assertion = client_assertion(client_key, @cimd_pkjwt_client_id)

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "private_key_jwt fails when the assertion is not signed by the document's jwks" do
      doc_key = JOSE.JWK.generate_key({:ec, "P-256"})
      attacker_key = JOSE.JWK.generate_key({:ec, "P-256"})

      CimdFetcher.script(@cimd_pkjwt_client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "private_key_jwt",
        "jwks" => %{"keys" => [public_jwk(doc_key)]}
      })

      # The assertion is signed by a key NOT in the document's jwks.
      assertion = client_assertion(attacker_key, @cimd_pkjwt_client_id)

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          "client_assertion" => assertion
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end

    test "a client_secret presented for a CIMD client_id is refused" do
      CimdFetcher.script(@cimd_public_client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "none"
      })

      # CIMD clients hold no symmetric secret; the resolved document's registered
      # method rejects secret authentication with the generic invalid_client message.
      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => @cimd_public_client_id,
          "client_secret" => "anything"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert body(conn)["error_description"] == "client authentication failed"
    end

    test "CIMD methods override colliding registry secrets before Basic or post verification" do
      test_pid = self()

      for {client_id, document_method} <- [
            {@cimd_public_client_id, "none"},
            {@cimd_pkjwt_client_id, "private_key_jwt"}
          ] do
        doc_key = JOSE.JWK.generate_key({:ec, "P-256"})

        doc =
          %{
            "redirect_uris" => ["https://app.example/cb"],
            "token_endpoint_auth_method" => document_method
          }
          |> then(fn base ->
            if document_method == "private_key_jwt" do
              Map.put(base, "jwks", %{"keys" => [public_jwk(doc_key)]})
            else
              base
            end
          end)

        CimdFetcher.script(client_id, doc)

        legacy_client = %{id: client_id, secret: "old-valid-secret"}

        for presented_method <- [:client_secret_basic, :client_secret_post] do
          put_config(
            load_client: fn _id ->
              send(test_pid, :colliding_registry_lookup)
              {:ok, legacy_client}
            end,
            client_auth_method: fn _client -> presented_method end,
            verify_dummy_client_secret: fn _secret -> send(test_pid, :dummy_secret_checked) end,
            verify_client_secret: fn client, supplied ->
              send(test_pid, {:colliding_secret_verification, client})
              client == legacy_client and supplied == legacy_client.secret
            end
          )

          conn =
            case presented_method do
              :client_secret_basic ->
                params = %{"grant_type" => "unsupported"}

                :post
                |> conn(@endpoint_path, params)
                |> put_token_content_type()
                |> put_req_header(
                  "authorization",
                  "Basic " <> Base.encode64(URI.encode_www_form(client_id) <> ":" <> legacy_client.secret)
                )
                |> TokenController.create(params)

              :client_secret_post ->
                post_token(%{
                  "grant_type" => "unsupported",
                  "client_id" => client_id,
                  "client_secret" => legacy_client.secret
                })
            end

          assert body(conn)["error"] == "invalid_client"
          refute_receive :colliding_registry_lookup
          assert_receive :dummy_secret_checked
          refute_receive {:colliding_secret_verification, _client}
        end
      end
    end

    test "unavailable CIMD metadata refuses colliding registry credentials without crashing" do
      test_pid = self()
      unavailable_client_id = "https://app.example/clients/unavailable.json"

      put_config(
        load_client: fn _id ->
          send(test_pid, :colliding_registry_lookup)
          {:ok, %{id: unavailable_client_id, secret: "old-valid-secret"}}
        end,
        client_auth_method: fn _client -> :client_secret_post end,
        verify_dummy_client_secret: fn _secret -> send(test_pid, :dummy_secret_checked) end,
        verify_client_secret: fn client, _secret ->
          send(test_pid, {:secret_verification_client, client})
          false
        end
      )

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_id" => unavailable_client_id,
          "client_secret" => "old-valid-secret"
        })

      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
      assert_receive :dummy_secret_checked
      refute_receive {:secret_verification_client, _client}
      refute_receive :colliding_registry_lookup
    end

    test "an authorization_code exchange runs :authorize_scope on a CIMD client with no scope member" do
      enable_minting()

      # A CIMD document that declares NO `scope` member (the ChatGPT MCP
      # connector's document does exactly this), so the bare metadata map handed
      # to the host policy callbacks carries no scope key at all.
      CimdFetcher.script(@cimd_public_client_id, %{
        "redirect_uris" => [@redirect_uri],
        "token_endpoint_auth_method" => "none"
      })

      # A scope policy written for a registered client reads `client.scopes`,
      # which would `KeyError` on the bare CIMD map (500-ing the token endpoint)
      # without the host_client guard. It must instead see an empty declared set.
      test_pid = self()

      put_config(
        code_store: cimd_code_store(["openid"]),
        authorize_scope: fn client, requested ->
          send(test_pid, {:authorize_scope_saw, client.scopes})
          {:ok, requested}
        end
      )

      conn =
        post_token(%{
          "grant_type" => "authorization_code",
          "client_id" => @cimd_public_client_id,
          "code" => Process.get(:auth_code),
          "code_verifier" => @code_verifier,
          "redirect_uri" => @redirect_uri
        })

      assert conn.status == 200
      assert body(conn)["scope"] == "openid"
      assert_receive {:authorize_scope_saw, []}
    end

    test "supports token_endpoint_auth_methods_supported array on CIMD documents" do
      client_id = "https://app.example/clients/#{System.unique_integer([:positive])}/auth-methods.json"
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})

      CimdFetcher.script(client_id, %{
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_methods_supported" => ["none", "private_key_jwt"],
        "jwks" => %{"keys" => [public_jwk(client_key)]}
      })

      assertion = client_assertion(client_key, client_id)

      conn =
        post_token(%{
          "grant_type" => "unsupported",
          "client_assertion_type" => "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
          "client_assertion" => assertion
        })

      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "omitted CIMD token_endpoint_auth_method defaults to none" do
      client_id = "https://app.example/clients/#{System.unique_integer([:positive])}/omitted-auth.json"

      CimdFetcher.script(client_id, %{
        "redirect_uris" => ["https://app.example/cb"]
      })

      conn = post_token(%{"grant_type" => "unsupported", "client_id" => client_id})
      assert body(conn)["error"] == "unsupported_grant_type"
    end

    test "transient CIMD fetch failure returns HTTP 503 temporarily_unavailable" do
      client_id = "https://app.example/clients/#{System.unique_integer([:positive])}/transient-503.json"
      CimdFetcher.script_error(client_id, {:status, 503})

      conn = post_token(%{"grant_type" => "unsupported", "client_id" => client_id})
      assert conn.status == 503
      assert body(conn)["error"] == "temporarily_unavailable"
    end

    test "terminal CIMD fetch failure returns HTTP 400 invalid_client" do
      client_id = "https://app.example/clients/#{System.unique_integer([:positive])}/terminal-404.json"
      CimdFetcher.script_error(client_id, {:status, 404})

      conn = post_token(%{"grant_type" => "unsupported", "client_id" => client_id})
      assert conn.status == 400
      assert body(conn)["error"] == "invalid_client"
    end
  end

  # ── Helpers ──────────────────────────────────────────────────────────────

  # Add the claim-shaped config the minting paths need: a keystore, a
  # principal kind, and a principal builder. The base setup already points
  # `keystore:` at this module's Keystore.
  defp enable_minting do
    put_config(
      principal_kinds: [@client_kind],
      build_principal: fn _client, subject, scope ->
        %{
          kind: "client",
          sub: ensure_sub(subject),
          scopes: scope,
          claims: %{}
        }
      end,
      client_id: fn client -> Map.get(client, :id) end
    )
  end

  defp capture_events do
    test_pid = self()
    put_config(on_event: fn event -> send(test_pid, {:event, event}) end)
  end

  defp attesto_config do
    :attesto_phoenix
    |> AttestoPhoenix.Config.from_otp_app(AttestoPhoenix.Config)
    |> AttestoPhoenix.Config.to_attesto_config(principal_kinds: [@client_kind])
  end

  # `client_credentials` uses the client_id as `sub`; the test client ids are
  # not prefixed, so namespace them to satisfy the principal kind's prefix.
  defp ensure_sub("oc_" <> _ = sub), do: sub
  defp ensure_sub(sub), do: "oc_" <> to_string(sub)

  # The bundled ETS stores' behaviour callbacks delegate to the default
  # (module-named) table, so they are started under their default names and
  # referenced by module. `ensure_started/1` tolerates a store already running
  # from an earlier test in this serial (`async: false`) run and clears its
  # state so each test sees an empty store.
  defp start_refresh_store, do: ensure_started(Attesto.RefreshStore.ETS)

  defp attested_refresh_store(Attesto.RefreshStore.ETS), do: start_refresh_store()
  defp attested_refresh_store(EctoRefreshStore), do: EctoRefreshStore

  defp start_nonce_store, do: ensure_started(Attesto.DPoP.NonceStore.ETS)

  defp ensure_started(store) do
    case start_supervised(store) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    store.reset()
    store
  end

  # A pre-seeded code store: redeeming the issued code returns the given grant.
  defp start_code_store(subject, scope, opts \\ []) do
    store = ensure_started(ETS)

    attrs =
      Map.merge(
        %{
          client_id: "public-1",
          redirect_uri: @redirect_uri,
          scope: scope,
          subject: subject,
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        },
        Map.new(opts)
      )

    {:ok, code} =
      Attesto.AuthorizationCode.issue(store, attrs)

    Process.put(:auth_code, code)
    store
  end

  defp start_ecto_code_store(subject, scope, opts) do
    attrs =
      Map.merge(
        %{
          client_id: "public-1",
          redirect_uri: @redirect_uri,
          scope: scope,
          subject: subject,
          code_challenge: @code_challenge,
          code_challenge_method: "S256"
        },
        Map.new(opts)
      )

    {:ok, code} = Attesto.AuthorizationCode.issue(EctoCodeStore, attrs)
    Process.put(:auth_code, code)
    EctoCodeStore
  end

  # A code store whose stored grant is bound to the CIMD client_id URL, so the
  # exchange resolves the CIMD document (public, none + PKCE) and runs the host
  # policy callbacks against its metadata map.
  defp cimd_code_store(scope) do
    store = ensure_started(ETS)

    {:ok, code} =
      Attesto.AuthorizationCode.issue(store, %{
        client_id: @cimd_public_client_id,
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: "oc_sub-1",
        code_challenge: @code_challenge,
        code_challenge_method: "S256"
      })

    Process.put(:auth_code, code)
    store
  end

  defp start_unbound_confidential_code_store(subject, scope, opts \\ []) do
    store = ensure_started(ETS)

    {:ok, code} =
      Attesto.AuthorizationCode.issue(
        store,
        Map.merge(
          %{
            client_id: "confidential-1",
            redirect_uri: @redirect_uri,
            scope: scope,
            subject: subject,
            claims: %{"nonce" => "n-confidential"}
          },
          Map.new(opts)
        )
      )

    Process.put(:auth_code, code)
    store
  end

  defp start_dpop_confidential_code_store(subject, scope, dpop_jkt) do
    store = ensure_started(ETS)

    {:ok, code} =
      Attesto.AuthorizationCode.issue(store, %{
        client_id: "confidential-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        dpop_jkt: dpop_jkt,
        # A DPoP (sender-constrained) client is a FAPI client and must use PKCE
        # (RequestPolicy.require_pkce?/2), so the grant carries an S256 challenge
        # and the exchange below presents the matching verifier.
        code_challenge: @code_challenge,
        claims: %{"nonce" => "n-confidential"}
      })

    Process.put(:auth_code, code)
    store
  end

  # A code store pre-seeded with an OpenID Connect authorization code: the
  # granted scope drives ID Token issuance, and `claims` carries the
  # Authentication Request context (nonce, auth_time, acr, amr) the ID Token
  # binds (OIDC Core §2, §3.1.3.7).
  defp start_openid_code_store(scope, claims) do
    store = ensure_started(ETS)

    {:ok, code} =
      Attesto.AuthorizationCode.issue(store, %{
        client_id: "public-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: "oc_sub-1",
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        claims: claims
      })

    Process.put(:auth_code, code)
    store
  end

  defp start_dpop_code_store(subject, scope, dpop_jkt) do
    store = ensure_started(ETS)

    {:ok, code} =
      Attesto.AuthorizationCode.issue(store, %{
        client_id: "public-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        dpop_jkt: dpop_jkt,
        claims: %{"nonce" => "n-dpop"}
      })

    Process.put(:auth_code, code)
    store
  end

  # A code store pre-seeded with a `family_id`-linked authorization provenance
  # marker (OAuth 2.0 Security BCP §4.13). RefreshToken.issue/3 owns a separate
  # generated family; the core composition binds replay metadata to that actual
  # family after issuance succeeds.
  # The reuse-tracking `ReuseCodeStore` implements the optional `take/1` +
  # `mark_consumed/2` pair, so a second redemption surfaces
  # `{:error, {:reuse, meta}}` from `Attesto.AuthorizationCode.redeem/4` to the
  # controller (the bundled `Attesto.CodeStore.ETS` does not track reuse).
  defp start_family_code_store(scope, family_id) do
    {:ok, _} = ReuseCodeStore.start_link()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ReuseCodeStore, %{
        client_id: "public-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: "oc_sub-1",
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        family_id: family_id
      })

    Process.put(:auth_code, code)
    ReuseCodeStore
  end

  # An `Attesto.Config` over this module's keystore for verifying minted ID
  # Tokens (OIDC Core §3.1.3.7). `audience` is irrelevant to an ID Token (its
  # `aud` is the client_id) but the core requires a non-empty one.
  defp id_token_config do
    Attesto.Config.new(
      issuer: "https://issuer.example",
      audience: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      principal_kinds: [@client_kind]
    )
  end

  defp post_refresh(refresh_token) do
    post_token(%{"grant_type" => "refresh_token", "client_id" => "public-1", "refresh_token" => refresh_token})
  end

  defp assert_refresh_refused(conn, description) do
    assert conn.status == 400
    assert body(conn) == %{"error" => "invalid_grant", "error_description" => description}
  end

  defp post_auth_code do
    post_token(%{
      "grant_type" => "authorization_code",
      "client_id" => "public-1",
      "code" => Process.get(:auth_code),
      "code_verifier" => @code_verifier,
      "redirect_uri" => @redirect_uri
    })
  end

  # Build a signed DPoP proof (RFC 9449 §4.2) for POST @endpoint_path. The
  # proof key is freshly generated per call; `nonce` is included when given.
  # The `jti` inside a compact DPoP proof, so a test can pre-burn it and make
  # the next presentation a replay.
  defp peek_jti(proof) do
    [_header, payload, _sig] = String.split(proof, ".", parts: 3)

    payload
    |> Base.url_decode64!(padding: false)
    |> JSON.decode!()
    |> Map.fetch!("jti")
  end

  defp dpop_proof(opts) do
    {proof, _jkt} = dpop_proof_and_jkt(opts)
    proof
  end

  defp dpop_proof_and_jkt(opts) do
    nonce = Keyword.get(opts, :nonce)
    jwk = Keyword.get(opts, :jwk) || JOSE.JWK.generate_key({:ec, "P-256"})
    {_, pub_map} = JOSE.JWK.to_public_map(jwk)

    payload =
      %{
        "htm" => "POST",
        "htu" => "https://issuer.example" <> Keyword.get(opts, :path, @endpoint_path),
        "iat" => System.system_time(:second),
        "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
      }
      |> maybe_put("nonce", nonce)
      |> maybe_put("ath", Keyword.get(opts, :ath))

    header = %{"alg" => "ES256", "typ" => "dpop+jwt", "jwk" => pub_map}
    {_, compact} = JOSE.JWS.compact(JOSE.JWT.sign(jwk, header, payload))
    {compact, Attesto.DPoP.compute_jkt(pub_map)}
  end

  defp post_refreshed_credential(access_token, key, id) do
    nonce = Attesto.CNonceStore.ETS.issue(60)

    {_, holder_proof} =
      key
      |> JOSE.JWT.sign(
        %{"alg" => "ES256", "typ" => "openid4vci-proof+jwt", "jwk" => public_jwk(key)},
        %{
          "iss" => "confidential-1",
          "aud" => "https://issuer.example",
          "iat" => System.system_time(:second),
          "nonce" => nonce
        }
      )
      |> JOSE.JWS.compact()

    {proof, _} =
      dpop_proof_and_jkt(
        jwk: key,
        path: "/oauth/credential",
        ath: :crypto.hash(:sha256, access_token) |> Base.url_encode64(padding: false)
      )

    params = %{"credential_identifier" => id, "proof" => %{"proof_type" => "jwt", "jwt" => holder_proof}}
    base = conn(:post, "/oauth/credential", params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_req_header("authorization", "DPoP " <> access_token)
    |> put_req_header("dpop", proof)
    |> CredentialController.create(params)
  end

  defp maybe_put(map, _k, nil), do: map
  defp maybe_put(map, k, v), do: Map.put(map, k, v)

  # POST with a DPoP header over an https-effective conn (so the proof's
  # https-only htu matches and DPoP binding is reachable).
  defp post_dpop(grant_type, proof) do
    # client_credentials is confidential-only (RFC 6749 §4.4), so authenticate as
    # the confidential client; DPoP sender-constrains the issued token on top.
    params = %{
      "grant_type" => grant_type,
      "client_id" => "confidential-1",
      "client_secret" => "s3cr3t",
      "scope" => "read"
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_auth_code(params, proof) do
    params = Map.put(params, "grant_type", "authorization_code")
    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_confidential_auth_code(proof) do
    params = %{
      "grant_type" => "authorization_code",
      "code" => Process.get(:auth_code),
      "redirect_uri" => @redirect_uri,
      "code_verifier" => @code_verifier
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("authorization", "Basic " <> Base.encode64("confidential-1:s3cr3t"))
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_private_key_jwt_auth_code(proof, client_key) do
    params = %{
      "grant_type" => "authorization_code",
      "code" => Process.get(:auth_code),
      "redirect_uri" => @redirect_uri,
      "code_verifier" => @code_verifier,
      "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
      "client_assertion" => client_assertion(client_key, "confidential-1")
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_confidential_refresh(refresh_token, proof, overrides \\ %{}) do
    params = %{
      "grant_type" => "refresh_token",
      "refresh_token" => refresh_token,
      "scope" => "openid offline_access"
    }

    params = Map.merge(params, overrides)

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("authorization", "Basic " <> Base.encode64("confidential-1:s3cr3t"))
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_private_key_jwt_refresh(refresh_token, proof, client_key) do
    params = %{
      "grant_type" => "refresh_token",
      "refresh_token" => refresh_token,
      "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
      "client_assertion" => client_assertion(client_key, "confidential-1")
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  # A PUBLIC client's authorization-code request: a `client_id` and no
  # credential of any kind, which is exactly what RFC 6749 §2.1 allows.
  defp post_public_code_grant(proof, code) do
    params = %{
      "grant_type" => "authorization_code",
      "client_id" => "public-1",
      "code" => code,
      "redirect_uri" => "https://app.example.com/cb",
      "code_verifier" => "verifier-that-is-long-enough-to-be-valid-0123456789"
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_dpop_public_refresh(refresh_token, proof) do
    params = %{
      "grant_type" => "refresh_token",
      "client_id" => "public-1",
      "refresh_token" => refresh_token,
      "scope" => "openid offline_access"
    }

    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp peek_claims(jwt) do
    config =
      Attesto.Config.new(
        issuer: "https://issuer.example",
        audience: "https://issuer.example",
        keystore: __MODULE__.Keystore,
        principal_kinds: [@client_kind]
      )

    {:ok, claims} = Attesto.Token.peek_signed_claims(config, jwt)
    claims
  end

  # A self-signed X.509 certificate DER for the mTLS thumbprint path, built
  # with OTP's test-root helper so `Attesto.MTLS.compute_thumbprint/1` accepts
  # it as a parseable certificate.
  defp self_signed_cert_der do
    %{cert: der} = :public_key.pkix_test_root_cert(~c"CN=attesto-test", [])
    der
  end

  defp mtls_auth_cert_der do
    extension = {:Extension, {2, 5, 29, 17}, false, [{:dNSName, ~c"client.example.com"}]}

    :public_key.pkix_test_data(%{
      root: [],
      intermediates: [],
      peer: [extensions: [extension]]
    })[:cert]
  end

  defp client_credentials_params do
    %{
      "grant_type" => "client_credentials",
      "client_id" => "confidential-1",
      "client_secret" => "s3cr3t",
      "scope" => "read"
    }
  end

  defp post_token(params) do
    :post
    |> conn(@endpoint_path, params)
    |> put_token_content_type()
    |> TokenController.create(params)
  end

  defp post_attested_token(params, provider, instance, proof) do
    {attestation, pop} = wallet_attestation_pair(provider, instance, "confidential-1")
    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)

    %{base | scheme: :https, host: "issuer.example", port: 443}
    |> put_token_content_type()
    |> put_req_header("oauth-client-attestation", attestation)
    |> put_req_header("oauth-client-attestation-pop", pop)
    |> put_req_header("dpop", proof)
    |> TokenController.create(params)
  end

  defp post_token_with_query(query, params) do
    :post
    |> conn(@endpoint_path <> "?" <> query, params)
    |> put_token_content_type()
    |> TokenController.create(params)
  end

  defp post_token_with_basic_auth(params) do
    :post
    |> conn(@endpoint_path, params)
    |> put_token_content_type()
    |> put_req_header("authorization", "Basic " <> Base.encode64("confidential-1:s3cr3t"))
    |> TokenController.create(params)
  end

  defp post_token_with_content_type(params, content_type) do
    :post
    |> conn(@endpoint_path, params)
    |> put_token_content_type(content_type)
    |> TokenController.create(params)
  end

  defp put_token_content_type(conn, content_type \\ @form_content_type) do
    put_req_header(conn, "content-type", content_type)
  end

  # Prepend raw request headers without `put_req_header/3`'s de-duplication, so a
  # conn can carry more than one header of the same name (e.g. two `DPoP` proofs).
  defp with_extra_req_headers(conn, headers) when is_list(headers) do
    %{conn | req_headers: headers ++ conn.req_headers}
  end

  defp body(conn), do: JSON.decode!(conn.resp_body)

  defp www_authenticate(conn), do: get_resp_header(conn, "www-authenticate")

  defp client_assertion(jwk, client_id, overrides \\ %{}, alg \\ "ES256") do
    now = System.system_time(:second)

    claims =
      Map.merge(
        %{
          "iss" => client_id,
          "sub" => client_id,
          "aud" => "https://issuer.example",
          "iat" => now,
          "exp" => now + 60,
          "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
        },
        overrides
      )

    header = %{"alg" => alg, "kid" => JOSE.JWK.thumbprint(jwk)}
    Attesto.JWS.sign_compact_jwk(jwk, header, claims)
  end

  defp wallet_attestation_pair(wallet_provider_key, instance_key, client_id) do
    now = System.system_time(:second)

    attestation =
      sign_jwt(
        wallet_provider_key,
        %{
          "alg" => "ES256",
          "typ" => "oauth-client-attestation+jwt",
          "kid" => JOSE.JWK.thumbprint(wallet_provider_key)
        },
        %{
          "sub" => client_id,
          "iat" => now,
          "exp" => now + 300,
          "cnf" => %{"jwk" => public_jwk(instance_key)}
        }
      )

    pop =
      sign_jwt(
        instance_key,
        %{"alg" => "ES256", "typ" => "oauth-client-attestation-pop+jwt"},
        %{
          "aud" => "https://issuer.example",
          "iat" => now,
          "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
        }
      )

    {attestation, pop}
  end

  defp sign_jwt(jwk, header, claims) do
    {_header, compact} = jwk |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    compact
  end

  defp public_jwk(jwk, overrides \\ %{}) do
    {_kty, map} = JOSE.JWK.to_public_map(jwk)

    Map.merge(
      map,
      Map.merge(%{"kid" => JOSE.JWK.thumbprint(jwk), "alg" => "ES256", "use" => "sig"}, overrides)
    )
  end

  defp replay_once do
    fn key, _ttl ->
      process_key = {:client_assertion_replay, key}

      if Process.get(process_key) do
        {:error, :replay}
      else
        Process.put(process_key, true)
        :ok
      end
    end
  end

  defp client_lookup(clients, id) do
    case Map.fetch(clients, id) do
      {:ok, client} -> {:ok, client}
      :error -> {:error, :not_found}
    end
  end

  # `AttestoPhoenix.config/0` resolves a validated `%AttestoPhoenix.Config{}`
  # from the host `:otp_app` config (via `AttestoPhoenix.Config.from_otp_app/2`).
  # The tests point the otp_app at this library and install the config under
  # both the main-module key and the Config-module key so resolution finds it
  # whichever key the resolver uses; overrides are merged so a single test can
  # override one callback.
  @config_keys [AttestoPhoenix, AttestoPhoenix.Config]

  defp conn(method, path, params) do
    Plug.Test.conn(method, path, params)
    |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
  end

  defp put_config(overrides) do
    prev_otp = Application.get_env(:attesto_phoenix, :otp_app)
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    for key <- @config_keys do
      current = Application.get_env(:attesto_phoenix, key, [])
      Application.put_env(:attesto_phoenix, key, Keyword.merge(current, overrides))
    end

    on_exit(fn ->
      for key <- @config_keys, do: Application.delete_env(:attesto_phoenix, key)

      if prev_otp do
        Application.put_env(:attesto_phoenix, :otp_app, prev_otp)
      else
        Application.delete_env(:attesto_phoenix, :otp_app)
      end
    end)
  end
end
