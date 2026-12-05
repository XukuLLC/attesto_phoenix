defmodule AttestoPhoenix.PostQuantumE2ETest do
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.{AuthorizationCode, CodeStore, DPoP, Key, MLDSA, PrincipalKind, RefreshStore, SigningAlg, Token}
  alias Attesto.Keystore.{Static, StaticAKP}
  alias Attesto.Test.DPoP, as: DPoPTest
  alias AttestoPhoenix.Config

  alias AttestoPhoenix.Controller.{
    DiscoveryController,
    IntrospectionController,
    JWKSController,
    OpenIDConfigurationController,
    TokenController,
    UserinfoController
  }

  alias AttestoPhoenix.Plug.Authenticate

  @code_verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @code_challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  @redirect_uri "https://client.example/cb"

  defmodule ClassicalKeystore do
    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  setup do
    generated = MLDSA.generate_key("ML-DSA-44")

    on_exit(fn ->
      Application.delete_env(:attesto, Static)
      Application.delete_env(:attesto, StaticAKP)
    end)

    case generated do
      {:ok, _private_jwk} ->
        {:ok, generated: generated}

      {:error, :unsupported} ->
        {:skip, "ML-DSA requires an OTP 29/OpenSSL 3.5-capable runtime"}

      {:error, reason} ->
        flunk("ML-DSA key generation failed on a capable runtime: #{inspect(reason)}")
    end
  end

  test "ML-DSA issuance, local verification, JWKS, and discovery agree", %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        configure_static_akp(private_jwk)

        host = host_config()
        protocol = Config.to_attesto_config(host)

        principal = %{
          kind: "client",
          sub: "oc_pq",
          scopes: ["read"],
          claims: %{"client_id" => "pq"}
        }

        assert protocol.post_quantum_signatures
        assert protocol.keystore == ClassicalKeystore
        assert Attesto.Config.access_token_keystore(protocol) == StaticAKP
        assert {:ok, %{access_token: token}} = Token.mint(protocol, principal, now: 1_700_000_000)
        assert token_header(token)["alg"] == "ML-DSA-44"
        assert {:ok, %{"sub" => "oc_pq"}} = Token.verify(protocol, token, now: 1_700_000_001)

        jwks =
          conn(:get, "/.well-known/jwks.json")
          |> put_private(:attesto_phoenix_config, host)
          |> JWKSController.show(%{})
          |> then(&JSON.decode!(&1.resp_body))

        assert %{"keys" => published} = jwks
        assert Enum.sort(Enum.map(published, & &1["kty"])) == ["AKP", "RSA"]
        public = Enum.find(published, &(&1["kty"] == "AKP"))
        assert public["alg"] == "ML-DSA-44"
        refute Map.has_key?(public, "priv")

        discovery =
          conn(:get, "/.well-known/oauth-authorization-server")
          |> put_private(:attesto_phoenix_config, host)
          |> put_private(:attesto_protocol_config, protocol)
          |> DiscoveryController.show(%{})
          |> then(&JSON.decode!(&1.resp_body))

        assert discovery["authorization_signing_alg_values_supported"] == ["RS256"]
        assert discovery["introspection_signing_alg_values_supported"] == ["RS256"]
        assert discovery["jwks_uri"] == "https://issuer.example/.well-known/jwks.json"

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "TokenController issues ML-DSA access tokens while ID tokens, signed introspection, and UserInfo stay classical",
       %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        configure_static_akp(private_jwk)
        host = full_host_config()

        # 1. authorization_code grant: ML-DSA access token + classical RS256 ID token + refresh token
        code = issue_authorization_code("oc_pq-client", "usr_pq_1", ["openid", "offline_access", "read"])

        code_conn =
          post_token(host, %{
            "grant_type" => "authorization_code",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "code" => code,
            "redirect_uri" => @redirect_uri,
            "code_verifier" => @code_verifier
          })

        assert code_conn.status == 200
        code_body = JSON.decode!(code_conn.resp_body)
        access_token = code_body["access_token"]
        id_token = code_body["id_token"]
        refresh_token = code_body["refresh_token"]

        assert token_header(access_token)["alg"] == "ML-DSA-44"
        assert token_header(id_token)["alg"] == "RS256"
        assert is_binary(refresh_token)

        # 2. Protected-resource plug accepts the ML-DSA access token
        authed =
          conn(:get, "/api/items")
          |> put_private(:attesto_phoenix_config, host)
          |> put_req_header("authorization", "Bearer " <> access_token)
          |> Authenticate.call(Authenticate.init([]))

        refute authed.halted
        assert authed.assigns.attesto_claims["sub"] == "usr_pq_1"
        assert authed.assigns.attesto_principal == %{id: "usr_pq_1"}

        # 3. Introspection returns active JSON and classical RS256 signed JWT
        introspect_json =
          post_introspect(host, %{"token" => access_token})

        assert introspect_json.status == 200
        assert JSON.decode!(introspect_json.resp_body)["active"] == true

        introspect_signed =
          post_introspect(host, %{"token" => access_token}, "application/token-introspection+jwt")

        assert introspect_signed.status == 200
        assert token_header(introspect_signed.resp_body)["alg"] == "RS256"

        # 4. UserInfo verifies the ML-DSA access token and signs UserInfo JWT with classical RS256
        userinfo_conn =
          conn(:get, "/oauth/userinfo")
          |> put_private(:attesto_phoenix_config, host)
          |> put_req_header("authorization", "Bearer " <> access_token)
          |> UserinfoController.userinfo(%{})

        assert userinfo_conn.status == 200
        assert get_resp_header(userinfo_conn, "content-type") |> List.first() =~ "application/jwt"
        assert token_header(userinfo_conn.resp_body)["alg"] == "RS256"

        # 5. refresh_token grant issues a fresh ML-DSA access token
        refresh_conn =
          post_token(host, %{
            "grant_type" => "refresh_token",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "refresh_token" => refresh_token
          })

        assert refresh_conn.status == 200
        refreshed_body = JSON.decode!(refresh_conn.resp_body)
        assert token_header(refreshed_body["access_token"])["alg"] == "ML-DSA-44"

        # 6. client_credentials grant issues an ML-DSA access token
        cc_conn =
          post_token(host, %{
            "grant_type" => "client_credentials",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "scope" => "read"
          })

        assert cc_conn.status == 200
        cc_body = JSON.decode!(cc_conn.resp_body)
        assert token_header(cc_body["access_token"])["alg"] == "ML-DSA-44"

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "classical default fails closed on ML-DSA verification and ML-DSA DPoP proofs", %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        configure_static_akp(private_jwk)
        pq_host = full_host_config()

        # Mint an ML-DSA token using the opt-in server.
        cc_conn =
          post_token(pq_host, %{
            "grant_type" => "client_credentials",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "scope" => "read"
          })

        assert cc_conn.status == 200
        mldsa_token = JSON.decode!(cc_conn.resp_body)["access_token"]

        # Default classical config (access_token_keystore: nil,
        # post_quantum_signatures: false) issues classical access tokens and
        # fails closed on ML-DSA verification.
        classical_issuer = full_host_config(access_token_keystore: nil, post_quantum_signatures: false)

        classical_cc =
          post_token(classical_issuer, %{
            "grant_type" => "client_credentials",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "scope" => "read"
          })

        assert classical_cc.status == 200
        assert token_header(JSON.decode!(classical_cc.resp_body)["access_token"])["alg"] == "RS256"

        classical_verifier = classical_issuer
        assert {:error, _reason} = Token.verify(Config.to_attesto_config(classical_verifier), mldsa_token)

        denied =
          conn(:get, "/api/items")
          |> put_private(:attesto_phoenix_config, classical_verifier)
          |> put_req_header("authorization", "Bearer " <> mldsa_token)
          |> Authenticate.call(Authenticate.init([]))

        assert denied.halted
        assert denied.status == 401

        # Default classical TokenController rejects an ML-DSA DPoP proof.
        dpop_jwk = DPoPTest.generate_key("ML-DSA-44")
        proof = DPoPTest.proof(dpop_jwk, "POST", "https://issuer.example/oauth/token", post_quantum: true)

        dpop_denied =
          post_token(
            full_host_config(access_token_keystore: nil, post_quantum_signatures: false),
            %{
              "grant_type" => "client_credentials",
              "client_id" => "oc_pq-client",
              "client_secret" => "pq-secret",
              "scope" => "read"
            },
            [{"dpop", proof}]
          )

        assert dpop_denied.status == 400
        assert JSON.decode!(dpop_denied.resp_body)["error"] == "invalid_dpop_proof"

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "explicit post_quantum_signatures: true accepts ML-DSA DPoP proofs at TokenController and protected resources",
       %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        configure_static_akp(private_jwk)
        host = full_host_config()

        dpop_jwk = DPoPTest.generate_key("ML-DSA-44")
        token_proof = DPoPTest.proof(dpop_jwk, "POST", "https://issuer.example/oauth/token", post_quantum: true)

        token_conn =
          post_token(
            host,
            %{
              "grant_type" => "client_credentials",
              "client_id" => "oc_pq-client",
              "client_secret" => "pq-secret",
              "scope" => "read"
            },
            [{"dpop", token_proof}]
          )

        assert token_conn.status == 200
        body = JSON.decode!(token_conn.resp_body)
        assert body["token_type"] == "DPoP"
        access_token = body["access_token"]
        assert token_header(access_token)["alg"] == "ML-DSA-44"

        resource_proof =
          DPoPTest.proof(dpop_jwk, "GET", "https://resource.example/api/items",
            access_token: access_token,
            post_quantum: true
          )

        authed =
          conn(:get, "/api/items")
          |> put_private(:attesto_phoenix_config, host)
          |> put_req_header("authorization", "DPoP " <> access_token)
          |> put_req_header("dpop", resource_proof)
          |> Authenticate.call(Authenticate.init([]))

        refute authed.halted
        assert authed.assigns.attesto_claims["cnf"]["jkt"] == DPoP.compute_jkt(Key.public_map(dpop_jwk))

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "Phase 1 publish overlap exposes AKP in JWKS while keeping OAuth and OIDC discovery classical",
       %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        Application.put_env(:attesto, Static,
          signing_pem: ClassicalKeystore.signing_pem(),
          verification_pems: [ClassicalKeystore.signing_pem()],
          verification_jwks: [Key.public_map(private_jwk)]
        )

        host =
          full_host_config(
            keystore: Static,
            access_token_keystore: nil,
            post_quantum_signatures: false
          )

        protocol = Config.to_attesto_config(host)

        jwks =
          conn(:get, "/.well-known/jwks.json")
          |> put_private(:attesto_phoenix_config, host)
          |> JWKSController.show(%{})
          |> then(&JSON.decode!(&1.resp_body))

        assert Enum.sort(Enum.map(jwks["keys"], & &1["kty"])) == ["AKP", "RSA"]
        refute Map.has_key?(Enum.find(jwks["keys"], &(&1["kty"] == "AKP")), "priv")

        oauth_discovery =
          conn(:get, "/.well-known/oauth-authorization-server")
          |> put_private(:attesto_phoenix_config, host)
          |> put_private(:attesto_protocol_config, protocol)
          |> DiscoveryController.show(%{})
          |> then(&JSON.decode!(&1.resp_body))

        assert oauth_discovery["authorization_signing_alg_values_supported"] == ["RS256"]
        assert oauth_discovery["introspection_signing_alg_values_supported"] == ["RS256"]
        refute Enum.any?(oauth_discovery["dpop_signing_alg_values_supported"], &SigningAlg.post_quantum_alg?/1)

        oidc_discovery =
          conn(:get, "/.well-known/openid-configuration")
          |> put_private(:attesto_phoenix_config, host)
          |> put_private(:attesto_protocol_config, protocol)
          |> OpenIDConfigurationController.show(%{})
          |> then(&JSON.decode!(&1.resp_body))

        assert oidc_discovery["id_token_signing_alg_values_supported"] == ["RS256"]
        assert oidc_discovery["userinfo_signing_alg_values_supported"] == ["RS256"]
        assert oidc_discovery["authorization_signing_alg_values_supported"] == ["RS256"]
        assert oidc_discovery["introspection_signing_alg_values_supported"] == ["RS256"]
        refute Enum.any?(oidc_discovery["dpop_signing_alg_values_supported"], &SigningAlg.post_quantum_alg?/1)

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  test "Phase 3 sign overlap verifies both outgoing classical and new ML-DSA access tokens", %{generated: generated} do
    case generated do
      {:ok, private_jwk} ->
        # Mint an outgoing classical RSA access token before cutover.
        classical_host = full_host_config(access_token_keystore: nil, post_quantum_signatures: false)

        classical_conn =
          post_token(classical_host, %{
            "grant_type" => "client_credentials",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "scope" => "read"
          })

        assert classical_conn.status == 200
        classical_token = JSON.decode!(classical_conn.resp_body)["access_token"]
        assert token_header(classical_token)["alg"] == "RS256"

        # Cut over access tokens to StaticAKP while retaining the outgoing classical PEM in verification_pems.
        Application.put_env(:attesto, StaticAKP,
          signing_jwk: private_jwk,
          verification_jwks: [Key.public_map(private_jwk)],
          verification_pems: [ClassicalKeystore.signing_pem()]
        )

        overlap_host = full_host_config()

        pq_conn =
          post_token(overlap_host, %{
            "grant_type" => "client_credentials",
            "client_id" => "oc_pq-client",
            "client_secret" => "pq-secret",
            "scope" => "read"
          })

        assert pq_conn.status == 200
        pq_token = JSON.decode!(pq_conn.resp_body)["access_token"]
        assert token_header(pq_token)["alg"] == "ML-DSA-44"

        for token <- [classical_token, pq_token] do
          authed =
            conn(:get, "/api/items")
            |> put_private(:attesto_phoenix_config, overlap_host)
            |> put_req_header("authorization", "Bearer " <> token)
            |> Authenticate.call(Authenticate.init([]))

          refute authed.halted
          assert authed.assigns.attesto_claims["client_id"] == "oc_pq-client"
        end

      {:error, reason} ->
        assert reason in [:generation_failed, :unsupported]
    end
  end

  defp configure_static_akp(private_jwk) do
    Application.put_env(:attesto, StaticAKP,
      signing_jwk: private_jwk,
      verification_jwks: [Key.public_map(private_jwk)]
    )
  end

  defp host_config do
    Config.new(
      issuer: "https://issuer.example",
      audience: "https://resource.example",
      keystore: ClassicalKeystore,
      access_token_keystore: StaticAKP,
      post_quantum_signatures: true,
      repo: __MODULE__.Repo,
      principal_kinds: [
        PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      ],
      load_client: fn _ -> {:error, :not_found} end,
      verify_client_secret: fn _, _ -> false end,
      load_principal: fn _ -> {:error, :not_found} end
    )
  end

  defp full_host_config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://resource.example",
          keystore: ClassicalKeystore,
          access_token_keystore: StaticAKP,
          post_quantum_signatures: true,
          repo: __MODULE__.Repo,
          require_https: false,
          openid_provider: true,
          authorization_endpoint: "https://issuer.example/authorize",
          userinfo_endpoint: "https://issuer.example/oauth/userinfo",
          code_store: ensure_started(CodeStore.ETS),
          refresh_store: ensure_started(RefreshStore.ETS),
          replay_check: fn _key, _ttl -> :ok end,
          principal_kinds: [
            PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}]),
            PrincipalKind.new("user", "usr_")
          ],
          load_client: fn
            "oc_pq-client" -> {:ok, %{id: "oc_pq-client", secret: "pq-secret"}}
            _ -> {:error, :not_found}
          end,
          verify_client_secret: fn %{secret: expected}, given -> expected == given end,
          client_auth_method: fn _client -> :client_secret_post end,
          authorize_scope: fn _client, scopes -> {:ok, scopes} end,
          build_principal: fn
            _client, "usr_" <> _ = subject, scopes ->
              %{kind: "user", sub: subject, scopes: scopes, claims: %{}}

            %{id: client_id}, subject, scopes ->
              %{kind: "client", sub: subject, scopes: scopes, claims: %{"client_id" => client_id}}
          end,
          load_principal: fn sub -> {:ok, %{id: sub}} end,
          build_id_token_claims: fn _client, subject, _scopes, _requested ->
            {:ok, %{"sub" => subject, "name" => "PQ User"}}
          end,
          build_userinfo_claims: fn subject, _scopes, _requested ->
            %{"sub" => subject, "name" => "PQ User"}
          end,
          client_userinfo_signed_response_alg: fn _client_id -> "RS256" end
        ],
        overrides
      )
    )
  end

  defp issue_authorization_code(client_id, subject, scope) do
    store = ensure_started(CodeStore.ETS)

    {:ok, code} =
      AuthorizationCode.issue(store, %{
        client_id: client_id,
        redirect_uri: @redirect_uri,
        subject: subject,
        scope: scope,
        code_challenge: @code_challenge,
        code_challenge_method: "S256"
      })

    code
  end

  defp ensure_started(store) do
    case store.start_link([]) do
      {:ok, _pid} -> store
      {:error, {:already_started, _pid}} -> store
    end
  end

  defp post_token(host, params, extra_headers \\ []) do
    body = URI.encode_query(params)

    conn =
      :post
      |> conn("/oauth/token", body)
      |> put_private(:attesto_phoenix_config, host)
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> Map.put(:params, params)
      |> Map.put(:body_params, params)

    conn =
      Enum.reduce(extra_headers, conn, fn {name, value}, acc ->
        put_req_header(acc, name, value)
      end)

    TokenController.create(conn, params)
  end

  defp post_introspect(host, params, accept \\ "application/json") do
    full_params =
      Map.merge(%{"client_id" => "oc_pq-client", "client_secret" => "pq-secret"}, params)

    body = URI.encode_query(full_params)

    :post
    |> conn("/oauth/introspect", body)
    |> put_private(:attesto_phoenix_config, host)
    |> put_req_header("content-type", "application/x-www-form-urlencoded")
    |> put_req_header("accept", accept)
    |> Map.put(:params, full_params)
    |> Map.put(:body_params, full_params)
    |> IntrospectionController.create(full_params)
  end

  defp token_header(token) do
    [encoded | _rest] = String.split(token, ".")
    encoded |> Base.url_decode64!(padding: false) |> JSON.decode!()
  end
end
