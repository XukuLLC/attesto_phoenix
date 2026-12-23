defmodule AttestoPhoenix.Controller.DiscoveryControllerTest do
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test

  alias Attesto.Config, as: ProtocolConfig
  alias Attesto.PrincipalKind
  alias Attesto.RequestObject.Policy
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.DiscoveryController
  alias AttestoPhoenix.Controller.OpenIDConfigurationController

  @issuer "https://issuer.example"

  # A keystore module reference is all Attesto.Config validation requires
  # (it checks the value is a module, not that it implements anything).
  defmodule StubKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  defmodule StubLogoutStore do
    @moduledoc false
    @behaviour Attesto.LogoutSessionStore

    @impl true
    def record(_entry), do: :ok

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

  # Build the host-facing AttestoPhoenix.Config. Only the members the
  # discovery document sources from it are varied by the tests.
  defp host_config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: @issuer,
          audience: "https://api.example.com",
          keystore: StubKeystore,
          repo: __MODULE__.StubRepo,
          load_client: fn _ -> {:error, :not_found} end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _, _ -> false end,
          load_principal: fn _ -> {:error, :not_found} end,
          replay_check: fn _key, _ttl -> :ok end
        ],
        overrides
      )
    )
  end

  # Build the protocol-level Attesto.Config the core metadata builder reads.
  # principal_kinds is legitimate test-owned policy.
  defp protocol_config do
    ProtocolConfig.new(
      issuer: @issuer,
      audience: @issuer,
      keystore: StubKeystore,
      principal_kinds: [
        PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      ]
    )
  end

  # Invoke the controller action directly with both configs placed where the
  # action expects them, mirroring what a router pipeline installs.
  defp call_show(host, protocol) do
    conn(:get, "/.well-known/oauth-authorization-server")
    |> put_private(:attesto_phoenix_config, host)
    |> put_private(:attesto_protocol_config, protocol)
    |> DiscoveryController.show(%{})
  end

  defp decode_body(conn), do: JSON.decode!(conn.resp_body)

  describe "show/2" do
    test "both discovery documents agree on request parameter support" do
      for supported <- [false, true] do
        overrides = if supported, do: [client_jwks: fn _ -> %{"keys" => []} end], else: []
        config = host_config(overrides)
        oauth = decode_body(call_show(config, protocol_config()))

        openid =
          conn(:get, "/.well-known/openid-configuration")
          |> put_private(:attesto_phoenix_config, config)
          |> put_private(:attesto_protocol_config, protocol_config())
          |> OpenIDConfigurationController.show(%{})
          |> decode_body()

        for document <- [oauth, openid] do
          assert document["request_parameter_supported"] == supported
          assert document["request_uri_parameter_supported"] == false
        end
      end
    end

    test "experimental refresh expiration discovery is opt-in and declares only token timeouts" do
      refute Map.has_key?(
               decode_body(call_show(host_config(), protocol_config())),
               "refresh_token_expiration_types_supported"
             )

      body = decode_body(call_show(host_config(refresh_token_expiration_metadata: true), protocol_config()))
      assert body["refresh_token_expiration_types_supported"] == ["token_timeout"]
    end

    test "renders the RFC 8414 protocol members as JSON" do
      conn = call_show(host_config(), protocol_config())
      body = decode_body(conn)

      assert conn.status == 200
      assert body["issuer"] == @issuer
      # RFC 8414 §2: authorization_endpoint is REQUIRED for the code flow and
      # must be present in the OAuth metadata, derived from the same path
      # resolution as token_endpoint.
      assert body["authorization_endpoint"] == "#{@issuer}/oauth/authorize"
      assert body["token_endpoint"] == "#{@issuer}/oauth/token"
      assert body["revocation_endpoint"] == "#{@issuer}/oauth/revoke"
      assert body["jwks_uri"] == "#{@issuer}/.well-known/jwks.json"
      assert "code" in body["response_types_supported"]

      assert body["response_modes_supported"] ==
               ["query", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"]
    end

    test "advertises the configured :response_modes_supported" do
      body = decode_body(call_show(host_config(response_modes_supported: ["query", "query.jwt"]), protocol_config()))

      assert body["response_modes_supported"] == ["query", "query.jwt"]
    end

    test "snapshots the complete current RFC 8414 metadata map" do
      host =
        host_config(
          scopes_supported: ["profile", "email"],
          require_pushed_authorization_requests: true,
          device_authorization: [enabled: true],
          device_code_store: StubKeystore,
          ciba: [enabled: true, delivery_modes: [:poll, :ping], request_signing_algs: ["PS256", "ES256"]],
          ciba_store: StubKeystore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end,
          logout: [enabled: true],
          terminate_session: fn conn, _ctx -> {:ok, conn} end,
          logout_session_store: StubLogoutStore,
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          client_id_metadata: [enabled: true],
          client_jwks: fn _client -> %{"keys" => []} end,
          request_object_policy: Policy.fapi_message_signing(),
          authorization_response_iss: true,
          mtls_enabled: true,
          cert_der: fn _conn -> nil end,
          register_client: fn _metadata -> {:ok, %{}} end
        )

      conn = call_show(host, protocol_config())
      body = decode_body(conn)

      snapshot = %{
        "authorization_endpoint" => "https://issuer.example/oauth/authorize",
        "authorization_response_iss_parameter_supported" => true,
        "authorization_signing_alg_values_supported" => ["RS256"],
        "backchannel_authentication_endpoint" => "https://issuer.example/oauth/bc-authorize",
        "backchannel_authentication_request_signing_alg_values_supported" => ["PS256", "ES256"],
        "backchannel_logout_session_supported" => true,
        "backchannel_logout_supported" => true,
        "backchannel_token_delivery_modes_supported" => ["poll", "ping"],
        "backchannel_user_code_parameter_supported" => false,
        "client_id_metadata_document_supported" => true,
        "code_challenge_methods_supported" => ["S256"],
        "device_authorization_endpoint" => "https://issuer.example/oauth/device_authorization",
        "dpop_signing_alg_values_supported" => [
          "ES256",
          "ES384",
          "ES512",
          "RS256",
          "RS384",
          "RS512",
          "PS256",
          "PS384",
          "PS512",
          "EdDSA",
          "Ed25519",
          "Ed448"
        ],
        "end_session_endpoint" => "https://issuer.example/oauth/end_session",
        "grant_types_supported" => [
          "authorization_code",
          "refresh_token",
          "client_credentials",
          "urn:ietf:params:oauth:grant-type:token-exchange",
          "urn:ietf:params:oauth:grant-type:device_code",
          "urn:openid:params:grant-type:ciba"
        ],
        "introspection_endpoint" => "https://issuer.example/oauth/introspect",
        "introspection_endpoint_auth_methods_supported" => [
          "client_secret_basic",
          "client_secret_post",
          "private_key_jwt"
        ],
        "introspection_endpoint_auth_signing_alg_values_supported" => [
          "PS256",
          "ES256",
          "EdDSA",
          "Ed25519"
        ],
        "introspection_signing_alg_values_supported" => ["RS256"],
        "issuer" => "https://issuer.example",
        "jwks_uri" => "https://issuer.example/.well-known/jwks.json",
        "pushed_authorization_request_endpoint" => "https://issuer.example/oauth/par",
        "registration_endpoint" => "https://issuer.example/oauth/register",
        "revocation_endpoint" => "https://issuer.example/oauth/revoke",
        "revocation_endpoint_auth_methods_supported" => [
          "client_secret_basic",
          "client_secret_post",
          "private_key_jwt",
          "none"
        ],
        "revocation_endpoint_auth_signing_alg_values_supported" => [
          "PS256",
          "ES256",
          "EdDSA",
          "Ed25519"
        ],
        "request_parameter_supported" => true,
        "request_uri_parameter_supported" => false,
        "request_object_signing_alg_values_supported" => [
          "PS256",
          "ES256",
          "EdDSA",
          "Ed25519"
        ],
        "require_pushed_authorization_requests" => true,
        "require_signed_request_object" => true,
        "response_modes_supported" => ["query", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"],
        "response_types_supported" => ["code"],
        "scopes_supported" => ["openid", "profile", "email"],
        "token_endpoint" => "https://issuer.example/oauth/token",
        "token_endpoint_auth_methods_supported" => [
          "client_secret_basic",
          "client_secret_post",
          "private_key_jwt",
          "none"
        ],
        "token_endpoint_auth_signing_alg_values_supported" => [
          "PS256",
          "ES256",
          "EdDSA",
          "Ed25519"
        ],
        "tls_client_certificate_bound_access_tokens" => true
      }

      assert body == snapshot
    end

    test "advertises a validated external authorization endpoint override" do
      external = "https://login.example/authorize"
      body = call_show(host_config(authorization_endpoint: external), protocol_config()) |> decode_body()

      assert body["authorization_endpoint"] == external
    end

    test "advertises device_authorization_endpoint + device_code grant only when enabled (RFC 8628)" do
      # Off by default.
      off = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(off, "device_authorization_endpoint")
      refute "urn:ietf:params:oauth:grant-type:device_code" in off["grant_types_supported"]

      # On when the host enables the grant.
      enabled = host_config(device_authorization: [enabled: true], device_code_store: StubKeystore)
      on = call_show(enabled, protocol_config()) |> decode_body()
      assert on["device_authorization_endpoint"] == "#{@issuer}/oauth/device_authorization"
      assert "urn:ietf:params:oauth:grant-type:device_code" in on["grant_types_supported"]
    end

    test "advertises backchannel_authentication_endpoint + CIBA grant only when enabled (CIBA Core §4)" do
      off = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(off, "backchannel_authentication_endpoint")
      refute "urn:openid:params:grant-type:ciba" in off["grant_types_supported"]

      enabled =
        host_config(
          ciba: [enabled: true, login_hint_token_types_supported: ["urn:example:login-hint-token"]],
          ciba_store: StubKeystore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end
        )

      on = call_show(enabled, protocol_config()) |> decode_body()
      assert on["backchannel_authentication_endpoint"] == "#{@issuer}/oauth/bc-authorize"
      assert on["backchannel_token_delivery_modes_supported"] == ["poll", "ping"]
      assert on["backchannel_authentication_request_signing_alg_values_supported"] == ["PS256", "ES256"]
      assert on["backchannel_endpoint_login_hint_token_types_supported"] == ["urn:example:login-hint-token"]
      assert "urn:openid:params:grant-type:ciba" in on["grant_types_supported"]

      without_replay =
        host_config(
          ciba: [enabled: true, login_hint_token_types_supported: ["urn:example:login-hint-token"]],
          ciba_store: StubKeystore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end,
          replay_check: nil
        )
        |> call_show(protocol_config())
        |> decode_body()

      refute Map.has_key?(without_replay, "backchannel_authentication_request_signing_alg_values_supported")
      assert without_replay["backchannel_endpoint_login_hint_token_types_supported"] == ["urn:example:login-hint-token"]
    end

    test "advertises the JARM authorization signing algorithms (RFC 8414 / §5.4)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      # Same key as ID Tokens; the test keystore is RSA, so RS256.
      assert body["authorization_signing_alg_values_supported"] == ["RS256"]
    end

    test "advertises the introspection endpoint, auth methods, and signing algs (RFC 7662 / 9701)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["introspection_endpoint"] == "#{@issuer}/oauth/introspect"
      methods = body["introspection_endpoint_auth_methods_supported"]
      assert is_list(methods)
      refute "none" in methods

      assert body["introspection_endpoint_auth_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]

      assert body["introspection_signing_alg_values_supported"] == ["RS256"]
    end

    test "advertises S256 as the only code challenge method (RFC 7636)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["code_challenge_methods_supported"] == ["S256"]
    end

    test "advertises the DPoP signing algorithms (RFC 9449)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["dpop_signing_alg_values_supported"] == Attesto.DPoP.allowed_algs()
    end

    test "advertises only the grant types the token endpoint dispatches (RFC 6749)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["grant_types_supported"] ==
               [
                 "authorization_code",
                 "refresh_token",
                 "client_credentials",
                 "urn:ietf:params:oauth:grant-type:token-exchange"
               ]
    end

    test "advertises only the host-configured grant types when :grant_types_supported is narrowed" do
      # The advertised set is the same value the token endpoint enforces, so a
      # host that drops token-exchange to disable it sees discovery reflect it.
      host = host_config(grant_types_supported: ["authorization_code", "refresh_token"])

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["grant_types_supported"] == ["authorization_code", "refresh_token"]
      refute "urn:ietf:params:oauth:grant-type:token-exchange" in body["grant_types_supported"]
    end

    test "advertises an explicitly empty grant catalog without restoring defaults" do
      body = call_show(host_config(grant_types_supported: []), protocol_config()) |> decode_body()

      assert body["grant_types_supported"] == []
    end

    test "keeps an explicitly empty grant catalog when device authorization is enabled" do
      host =
        host_config(
          grant_types_supported: [],
          device_authorization: [enabled: true],
          device_code_store: StubKeystore
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["grant_types_supported"] == []
    end

    test "advertises only the client-auth methods the token endpoint accepts (RFC 8414)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      # The token endpoint reads a secret from HTTP Basic (client_secret_basic)
      # or the request body (client_secret_post), accepts private_key_jwt, and
      # admits a public client presenting only a client_id and relying on PKCE
      # (none).
      assert body["token_endpoint_auth_methods_supported"] ==
               ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"]

      assert body["revocation_endpoint_auth_methods_supported"] ==
               body["token_endpoint_auth_methods_supported"]
    end

    test "advertises configured token endpoint auth methods" do
      host = host_config(token_endpoint_auth_methods_supported: ["private_key_jwt"])

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_methods_supported"] == ["private_key_jwt"]
      assert body["revocation_endpoint_auth_methods_supported"] == ["private_key_jwt"]
      assert body["revocation_endpoint_auth_signing_alg_values_supported"] == host.client_auth_signing_algs
    end

    test "advertises an explicitly empty auth-method catalog without restoring defaults" do
      body =
        call_show(host_config(token_endpoint_auth_methods_supported: []), protocol_config())
        |> decode_body()

      assert body["token_endpoint_auth_methods_supported"] == []
      assert body["revocation_endpoint_auth_methods_supported"] == []
      refute Map.has_key?(body, "revocation_endpoint_auth_signing_alg_values_supported")
    end

    test "advertises both RFC 8705 methods, certificate-bound tokens, and mTLS endpoint aliases" do
      aliases = %{
        "token_endpoint" => "https://mtls.issuer.example/oauth/token",
        "introspection_endpoint" => "https://mtls.issuer.example/oauth/introspect"
      }

      host =
        host_config(
          token_endpoint_auth_methods_supported: ["tls_client_auth", "self_signed_tls_client_auth"],
          client_mtls_metadata: fn _client -> %{} end,
          client_jwks: fn _client -> %{"keys" => []} end,
          mtls_enabled: true,
          cert_der: fn _conn -> nil end,
          mtls_endpoint_aliases: aliases
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_methods_supported"] == [
               "tls_client_auth",
               "self_signed_tls_client_auth"
             ]

      assert body["tls_client_certificate_bound_access_tokens"] == true
      assert body["mtls_endpoint_aliases"] == aliases
    end

    test "advertises an explicitly enabled authorization-server-wide DPoP requirement" do
      default = call_show(host_config(), protocol_config()) |> decode_body()

      required =
        call_show(
          host_config(dpop_bound_access_tokens_required: true),
          protocol_config()
        )
        |> decode_body()

      refute Map.has_key?(default, "dpop_bound_access_tokens_required")
      assert required["dpop_bound_access_tokens_required"] == true
    end

    test "does not advertise mTLS-bound access tokens under the AS-wide DPoP policy" do
      body =
        call_show(
          host_config(
            mtls_enabled: true,
            dpop_bound_access_tokens_required: true,
            cert_der: fn _conn -> nil end
          ),
          protocol_config()
        )
        |> decode_body()

      assert body["dpop_bound_access_tokens_required"] == true
      refute Map.has_key?(body, "tls_client_certificate_bound_access_tokens")
    end

    test "advertises attest_jwt_client_auth only when Wallet Provider keys are configured" do
      without_keys = call_show(host_config(), protocol_config()) |> decode_body()

      with_keys =
        call_show(
          host_config(trusted_wallet_provider_jwks: %{"keys" => [%{"kty" => "EC"}]}),
          protocol_config()
        )
        |> decode_body()

      refute "attest_jwt_client_auth" in without_keys["token_endpoint_auth_methods_supported"]
      assert "attest_jwt_client_auth" in with_keys["token_endpoint_auth_methods_supported"]
    end

    test "advertises private_key_jwt signing algorithms for client assertions" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]
    end

    test "advertised signing algorithms reflect a configured :client_auth_signing_algs" do
      # The advertised metadata and the verification policy read the same Config
      # value, so they cannot drift: configuring the set changes discovery too.
      algs = ["PS256", "ES256", "RS256"]

      body =
        call_show(host_config(client_auth_signing_algs: algs), protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_signing_alg_values_supported"] == algs
      assert body["introspection_endpoint_auth_signing_alg_values_supported"] == algs
      assert body["revocation_endpoint_auth_signing_alg_values_supported"] == algs
    end

    test "omits endpoint auth signing algorithms without private_key_jwt" do
      host = host_config(token_endpoint_auth_methods_supported: ["client_secret_basic"])

      body = call_show(host, protocol_config()) |> decode_body()

      refute Map.has_key?(body, "introspection_endpoint_auth_signing_alg_values_supported")
      refute Map.has_key?(body, "revocation_endpoint_auth_signing_alg_values_supported")
    end

    test "advertises RFC 9207 authorization response iss support by default" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["authorization_response_iss_parameter_supported"] == true
    end

    test "omits RFC 9207 authorization response iss support when disabled" do
      body =
        call_show(host_config(authorization_response_iss: false), protocol_config())
        |> decode_body()

      refute Map.has_key?(body, "authorization_response_iss_parameter_supported")
    end

    test "advertises when pushed authorization requests are required" do
      host = host_config(require_pushed_authorization_requests: true)

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["require_pushed_authorization_requests"] == true
    end

    test "advertises configured scopes" do
      body =
        call_show(host_config(scopes_supported: ["read", "write"]), protocol_config())
        |> decode_body()

      assert body["scopes_supported"] == ["openid", "read", "write"]
    end

    test "advertises the effective OIDC catalog when no additional scopes are configured" do
      body = call_show(host_config(scopes_supported: []), protocol_config()) |> decode_body()

      assert body["scopes_supported"] == ["openid"]
    end

    test "omits registration_endpoint when dynamic registration is disabled" do
      body =
        call_show(host_config(registration_enabled: false), protocol_config())
        |> decode_body()

      refute Map.has_key?(body, "registration_endpoint")
    end

    test "advertises registration_endpoint when enabled (RFC 7591)" do
      host =
        host_config(
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          register_client: fn _ -> {:error, :unsupported} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["registration_endpoint"] == "#{@issuer}/oauth/register"
    end

    test "advertises endpoint URLs under a custom :oauth_path_prefix (RFC 8414 §2)" do
      host =
        host_config(
          oauth_path_prefix: "/mcp/oauth",
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          register_client: fn _ -> {:error, :unsupported} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      # token_endpoint comes from the core builder; this test passes the host
      # config's resolved token path into the protocol config the same way
      # to_attesto_config/2 does in production.
      assert body["pushed_authorization_request_endpoint"] == "#{@issuer}/mcp/oauth/par"
      assert body["revocation_endpoint"] == "#{@issuer}/mcp/oauth/revoke"
      assert body["registration_endpoint"] == "#{@issuer}/mcp/oauth/register"
      # The well-known JWKS document is anchored at the host root (RFC 8615) and
      # is NOT relocated by the prefix.
      assert body["jwks_uri"] == "#{@issuer}/.well-known/jwks.json"
    end

    test "an explicit per-endpoint override under the prefix wins over :oauth_path_prefix" do
      host =
        host_config(
          oauth_path_prefix: "/mcp/oauth",
          par_path: "/mcp/oauth/custom-par",
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          register_client: fn _ -> {:error, :unsupported} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["pushed_authorization_request_endpoint"] == "#{@issuer}/mcp/oauth/custom-par"
      # The unoverridden endpoint still follows the prefix.
      assert body["registration_endpoint"] == "#{@issuer}/mcp/oauth/register"
    end

    test "an override that leaves a custom :oauth_path_prefix fails fast at config build" do
      # The boot-time discovery guard (AttestoPhoenix.Config) rejects an override
      # that escapes the declared prefix: discovery would advertise the endpoint
      # at a path the router does not mount - the silent discovery mismatch.
      assert_raise ArgumentError, ~r/sits outside the configured :oauth_path_prefix/, fn ->
        host_config(oauth_path_prefix: "/mcp/oauth", par_path: "/custom/par")
      end
    end

    test "marks the response publicly cacheable (RFC 8414 §3)" do
      conn = call_show(host_config(), protocol_config())

      assert get_resp_header(conn, "cache-control") == ["public, max-age=3600"]
    end

    test "fails closed when the host config is not installed on the conn" do
      conn =
        conn(:get, "/.well-known/oauth-authorization-server")
        |> put_private(:attesto_protocol_config, protocol_config())

      assert_raise ArgumentError, fn -> DiscoveryController.show(conn, %{}) end
    end

    test "fails closed when the protocol config is not installed on the conn" do
      conn =
        conn(:get, "/.well-known/oauth-authorization-server")
        |> put_private(:attesto_phoenix_config, host_config())

      assert_raise RuntimeError, fn -> DiscoveryController.show(conn, %{}) end
    end
  end

  describe "show/2 signed request object metadata (RFC 9101 §10.5)" do
    test "advertises request_object_signing_alg_values_supported when JAR is supported" do
      # OAuth AS metadata (RFC 8414) carries the same JAR metadata as the OpenID
      # Provider document, so a FAPI client reading either sees identical support.
      host = host_config(client_jwks: fn _client -> %{"keys" => []} end)
      body = call_show(host, protocol_config()) |> decode_body()

      assert body["request_object_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]
    end

    test "omits the JAR metadata without request-object capability" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "request_object_signing_alg_values_supported")
      refute Map.has_key?(body, "require_signed_request_object")
    end

    test "advertises require_signed_request_object=true under the FAPI Message Signing policy" do
      host =
        host_config(
          request_object_policy: Policy.fapi_message_signing(),
          client_jwks: fn _client -> %{"keys" => []} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["require_signed_request_object"] == true

      assert body["request_object_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]
    end
  end

  describe "Ed25519 signing keystore metadata (RFC 9864)" do
    defmodule Ed25519Keystore do
      @moduledoc false
      @behaviour Attesto.Keystore

      @pem JOSE.JWK.generate_key({:okp, :Ed25519}) |> JOSE.JWK.to_pem() |> elem(1)

      @impl true
      def signing_pem, do: @pem

      @impl true
      def verification_pems, do: [@pem]
    end

    defmodule OverlapKeystore do
      @moduledoc false
      @behaviour Attesto.Keystore

      @current JOSE.JWK.generate_key({:okp, :Ed25519}) |> JOSE.JWK.to_pem() |> elem(1)
      @outgoing JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

      @impl true
      def signing_pem, do: @current

      @impl true
      def verification_pems, do: [@outgoing, @current]
    end

    test "advertises Ed25519 rather than deprecated EdDSA for an Ed25519 keystore" do
      host = host_config(keystore: Ed25519Keystore, openid_provider: true)

      protocol =
        ProtocolConfig.new(
          issuer: @issuer,
          audience: "https://api.example.com",
          keystore: Ed25519Keystore,
          principal_kinds: [
            PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
          ]
        )

      oauth_body = call_show(host, protocol) |> decode_body()

      assert oauth_body["authorization_signing_alg_values_supported"] == ["Ed25519"]
      assert oauth_body["introspection_signing_alg_values_supported"] == ["Ed25519"]

      oidc_body =
        conn(:get, "/.well-known/openid-configuration")
        |> put_private(:attesto_phoenix_config, host)
        |> put_private(:attesto_protocol_config, protocol)
        |> OpenIDConfigurationController.show(%{})
        |> decode_body()

      assert oidc_body["id_token_signing_alg_values_supported"] == ["Ed25519"]
      assert oidc_body["authorization_signing_alg_values_supported"] == ["Ed25519"]
      assert oidc_body["introspection_signing_alg_values_supported"] == ["Ed25519"]
    end

    test "advertises only the current signer during verification-key overlap" do
      host =
        host_config(
          keystore: OverlapKeystore,
          openid_provider: true,
          client_userinfo_signed_response_alg: fn _client -> nil end
        )

      protocol =
        ProtocolConfig.new(
          issuer: @issuer,
          audience: "https://api.example.com",
          keystore: OverlapKeystore,
          principal_kinds: [
            PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
          ]
        )

      oauth_body = call_show(host, protocol) |> decode_body()

      assert oauth_body["authorization_signing_alg_values_supported"] == ["Ed25519"]
      assert oauth_body["introspection_signing_alg_values_supported"] == ["Ed25519"]

      oidc_body =
        conn(:get, "/.well-known/openid-configuration")
        |> put_private(:attesto_phoenix_config, host)
        |> put_private(:attesto_protocol_config, protocol)
        |> OpenIDConfigurationController.show(%{})
        |> decode_body()

      assert oidc_body["id_token_signing_alg_values_supported"] == ["Ed25519"]
      assert oidc_body["userinfo_signing_alg_values_supported"] == ["Ed25519"]
      assert oidc_body["authorization_signing_alg_values_supported"] == ["Ed25519"]
      assert oidc_body["introspection_signing_alg_values_supported"] == ["Ed25519"]
    end

    test "advertises identity_chaining_requested_token_types_supported only when identity_chaining is enabled" do
      default_body = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(default_body, "identity_chaining_requested_token_types_supported")

      enabled_host =
        host_config(
          identity_chaining: [
            enabled: true,
            allowed_audiences: ["https://as-b.example"],
            requested_token_types: ["urn:ietf:params:oauth:token-type:jwt"]
          ]
        )

      enabled_body = call_show(enabled_host, protocol_config()) |> decode_body()

      assert enabled_body["identity_chaining_requested_token_types_supported"] == [
               "urn:ietf:params:oauth:token-type:jwt"
             ]
    end
  end

  defmodule StubRepo do
    @moduledoc false
  end
end
