defmodule AttestoPhoenix.Controller.OpenIDConfigurationControllerTest do
  use ExUnit.Case, async: true

  import Plug.Conn
  import Plug.Test

  alias Attesto.Config, as: ProtocolConfig
  alias Attesto.PrincipalKind
  alias Attesto.RequestObject.Policy
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.{OpenIDConfigurationController, RegistrationController}
  alias Plug.Router.Utils

  @issuer "https://issuer.example"
  @authorization_endpoint "https://issuer.example/authorize"
  @userinfo_endpoint "https://issuer.example/userinfo"

  # Metadata tests do not consume key material, but the protocol config still
  # validates the keystore callback contract at construction.
  defmodule StubKeystore do
    @moduledoc false
    def signing_pem, do: "unused"
    def verification_pems, do: ["unused"]
  end

  # A module reference is all the logout-metadata advertisement reads (the
  # store is only exercised by the end-session endpoint itself).
  defmodule StubStore do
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

  # Build the host-facing AttestoPhoenix.Config. Only the members the OpenID
  # Provider Metadata document sources from it are varied by the tests.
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
          replay_check: fn _key, _ttl -> :ok end,
          openid_provider: true,
          authorization_endpoint: @authorization_endpoint,
          userinfo_endpoint: @userinfo_endpoint,
          scopes_supported: ["profile", "email"],
          claims_supported: ["sub", "name", "email"]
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
  defp call_show(
         host,
         protocol,
         route_private \\ %{},
         path_params \\ %{},
         request_path \\ "/.well-known/openid-configuration"
       ) do
    route_private
    |> Enum.reduce(conn(:get, request_path), fn {key, value}, conn ->
      put_private(conn, key, value)
    end)
    |> Map.put(:path_params, path_params)
    |> put_private(:attesto_phoenix_config, host)
    |> put_private(:attesto_protocol_config, protocol)
    |> OpenIDConfigurationController.show(%{})
  end

  defp local_userinfo_route(path) do
    {[], segments} = Utils.build_path_match(path)
    %{attesto_phoenix_local_userinfo_route: {segments, 2}}
  end

  defp decode_body(conn), do: JSON.decode!(conn.resp_body)

  defp register(config, metadata) do
    :post
    |> conn("/oauth/register", metadata)
    |> Map.put(:scheme, :https)
    |> put_req_header("content-type", "application/json")
    |> Map.put(:body_params, metadata)
    |> put_private(:attesto_phoenix_config, config)
    |> RegistrationController.create(%{})
  end

  describe "show/2" do
    test "discovery and explicit registration share normalized OIDC scopes" do
      config =
        host_config(
          scopes_supported: ["profile", "email"],
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          registration_grant_types: ["client_credentials"],
          register_client: fn attrs -> {:ok, attrs} end
        )

      discovery = config |> call_show(protocol_config()) |> decode_body()

      registration =
        config
        |> register(%{"grant_types" => ["client_credentials"], "scope" => "openid profile"})

      assert discovery["scopes_supported"] == ["openid", "profile", "email"]
      assert registration.status == 201
      assert decode_body(registration)["scope"] == "openid profile"
    end

    test "explicit openid is not duplicated and omitted registration scope uses the effective catalog" do
      config =
        host_config(
          scopes_supported: ["openid", "profile"],
          registration_default_scope: :scopes_supported,
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          registration_grant_types: ["client_credentials"],
          register_client: fn attrs -> {:ok, attrs} end
        )

      discovery = config |> call_show(protocol_config()) |> decode_body()
      registration = register(config, %{"grant_types" => ["client_credentials"]})

      assert discovery["scopes_supported"] == ["openid", "profile"]
      assert registration.status == 201
      assert decode_body(registration)["scope"] == "openid profile"
    end

    test "OAuth-only configuration serves no Provider Metadata and rejects openid registration" do
      config =
        host_config(
          openid_provider: false,
          scopes_supported: ["read"],
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          registration_grant_types: ["client_credentials"],
          register_client: fn attrs -> {:ok, attrs} end
        )

      provider_metadata = call_show(config, protocol_config())
      registration = register(config, %{"grant_types" => ["client_credentials"], "scope" => "openid"})

      assert provider_metadata.status == 404
      assert registration.status == 400
      assert decode_body(registration)["error_description"] == "scope contains an unknown value"
    end

    test "normalization does not bypass host registration denial" do
      config =
        host_config(
          scopes_supported: ["profile"],
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          registration_grant_types: ["client_credentials"],
          register_client: fn _attrs -> {:error, :client_restricted} end
        )

      registration =
        register(config, %{"grant_types" => ["client_credentials"], "scope" => "openid"})

      assert registration.status == 400
      assert decode_body(registration)["error"] == "invalid_client_metadata"
    end

    test "advertises pairwise subjects and UserInfo signing once the host configures them" do
      body = decode_body(call_show(host_config(), protocol_config()))
      assert body["subject_types_supported"] == ["public"]
      refute Map.has_key?(body, "userinfo_signing_alg_values_supported")

      config =
        host_config(
          client_subject_type: fn _client -> "pairwise" end,
          pairwise_subject_salt: String.duplicate("k", 32),
          client_userinfo_signed_response_alg: fn _client -> nil end
        )

      body = decode_body(call_show(config, protocol_config()))
      assert body["subject_types_supported"] == ["public", "pairwise"]
      assert [alg] = body["userinfo_signing_alg_values_supported"]
      assert alg in body["id_token_signing_alg_values_supported"]
    end

    test "renders the required OIDC Provider Metadata fields as JSON" do
      conn = call_show(host_config(), protocol_config())
      body = decode_body(conn)

      assert conn.status == 200

      # Shared OAuth members (OpenID Connect Discovery §3 / RFC 8414).
      assert body["issuer"] == @issuer
      assert body["token_endpoint"] == "#{@issuer}/oauth/token"
      assert body["jwks_uri"] == "#{@issuer}/.well-known/jwks.json"
      assert "code" in body["response_types_supported"]

      # OIDC-required members fixed by protocol (OpenID Connect Discovery §3,
      # OpenID Connect Core §15.1 / §5.6).
      assert body["subject_types_supported"] == ["public"]
      assert body["id_token_signing_alg_values_supported"] == ["RS256"]
      assert body["claim_types_supported"] == ["normal"]

      # Host-owned endpoints sourced from AttestoPhoenix.Config (RFC 6749 §3.1,
      # OpenID Connect Core §5.3).
      assert body["authorization_endpoint"] == @authorization_endpoint
      assert body["userinfo_endpoint"] == @userinfo_endpoint
    end

    test "snapshots the complete current OpenID Provider Metadata map" do
      host =
        host_config(
          require_pushed_authorization_requests: true,
          device_authorization: [enabled: true],
          device_code_store: StubStore,
          ciba: [enabled: true, delivery_modes: [:poll, :ping], request_signing_algs: ["PS256", "ES256"]],
          ciba_store: StubStore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end,
          logout: [enabled: true],
          terminate_session: fn conn, _ctx -> {:ok, conn} end,
          logout_session_store: StubStore,
          session_management: [enabled: true, browser_state_secret: :crypto.strong_rand_bytes(32)],
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          client_id_metadata: [enabled: true],
          client_jwks: fn _client -> %{"keys" => []} end,
          request_object_policy: Policy.fapi_message_signing(),
          authorization_response_iss: true,
          mtls_enabled: true,
          cert_der: fn _conn -> nil end,
          register_client: fn _metadata -> {:ok, %{}} end,
          acr_values_supported: ["urn:mace:incommon:iap:silver"],
          ui_locales_supported: ["en", "fr"],
          claims_parameter_supported: true
        )

      conn = call_show(host, protocol_config())
      body = decode_body(conn)

      snapshot = %{
        "acr_values_supported" => ["urn:mace:incommon:iap:silver"],
        "authorization_endpoint" => "https://issuer.example/authorize",
        "authorization_response_iss_parameter_supported" => true,
        "authorization_signing_alg_values_supported" => ["RS256"],
        "backchannel_authentication_endpoint" => "https://issuer.example/oauth/bc-authorize",
        "backchannel_authentication_request_signing_alg_values_supported" => ["PS256", "ES256"],
        "backchannel_logout_session_supported" => true,
        "backchannel_logout_supported" => true,
        "backchannel_token_delivery_modes_supported" => ["poll", "ping"],
        "backchannel_user_code_parameter_supported" => false,
        "check_session_iframe" => "https://issuer.example/oauth/check_session",
        "claims_parameter_supported" => true,
        "claims_supported" => ["sub", "name", "email"],
        "claim_types_supported" => ["normal"],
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
        "frontchannel_logout_session_supported" => true,
        "frontchannel_logout_supported" => true,
        "grant_types_supported" => [
          "authorization_code",
          "refresh_token",
          "client_credentials",
          "urn:ietf:params:oauth:grant-type:token-exchange",
          "urn:ietf:params:oauth:grant-type:device_code",
          "urn:openid:params:grant-type:ciba"
        ],
        "id_token_signing_alg_values_supported" => ["RS256"],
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
        "request_object_signing_alg_values_supported" => [
          "PS256",
          "ES256",
          "EdDSA",
          "Ed25519"
        ],
        "request_parameter_supported" => true,
        "request_uri_parameter_supported" => false,
        "require_pushed_authorization_requests" => true,
        "require_signed_request_object" => true,
        "response_modes_supported" => ["query", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"],
        "response_types_supported" => ["code"],
        "scopes_supported" => ["openid", "profile", "email"],
        "subject_types_supported" => ["public"],
        "tls_client_certificate_bound_access_tokens" => true,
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
        "ui_locales_supported" => ["en", "fr"],
        "userinfo_endpoint" => "https://issuer.example/userinfo"
      }

      assert body == snapshot
    end

    test "advertises the logout and session-management metadata when enabled" do
      host =
        host_config(
          logout: [enabled: true],
          terminate_session: fn conn, _ctx -> {:ok, conn} end,
          logout_session_store: __MODULE__.StubStore,
          session_management: [enabled: true, browser_state_secret: :crypto.strong_rand_bytes(32)]
        )

      body = call_show(host, protocol_config()) |> decode_body()

      # RP-Initiated Logout 1.0 §3 + Back-Channel Logout 1.0 §2.1 +
      # Front-Channel Logout 1.0 §3 + Session Management 1.0 §3.3.
      assert body["end_session_endpoint"] == "#{@issuer}/oauth/end_session"
      assert body["backchannel_logout_supported"] == true
      assert body["backchannel_logout_session_supported"] == true
      assert body["frontchannel_logout_supported"] == true
      assert body["frontchannel_logout_session_supported"] == true
      assert body["check_session_iframe"] == "#{@issuer}/oauth/check_session"
    end

    test "advertises the CIBA metadata + grant only when enabled (CIBA Core §4)" do
      off = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(off, "backchannel_authentication_endpoint")
      refute "urn:openid:params:grant-type:ciba" in off["grant_types_supported"]

      host =
        host_config(
          ciba: [
            enabled: true,
            delivery_modes: [:poll, :ping],
            request_signing_algs: ["PS256", "ES256"],
            login_hint_token_types_supported: ["urn:example:login-hint-token"]
          ],
          ciba_store: __MODULE__.StubStore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["backchannel_authentication_endpoint"] == "#{@issuer}/oauth/bc-authorize"
      assert body["backchannel_token_delivery_modes_supported"] == ["poll", "ping"]
      assert body["backchannel_authentication_request_signing_alg_values_supported"] == ["PS256", "ES256"]
      assert body["backchannel_user_code_parameter_supported"] == false
      assert body["backchannel_endpoint_login_hint_token_types_supported"] == ["urn:example:login-hint-token"]
      assert "urn:openid:params:grant-type:ciba" in body["grant_types_supported"]

      without_replay =
        host_config(
          ciba: [
            enabled: true,
            delivery_modes: [:poll, :ping],
            request_signing_algs: ["PS256", "ES256"],
            login_hint_token_types_supported: ["urn:example:login-hint-token"]
          ],
          ciba_store: __MODULE__.StubStore,
          authenticate_ciba_user: fn _ -> {:ok, "user"} end,
          replay_check: nil
        )
        |> call_show(protocol_config())
        |> decode_body()

      refute Map.has_key?(without_replay, "backchannel_authentication_request_signing_alg_values_supported")
      assert without_replay["backchannel_endpoint_login_hint_token_types_supported"] == ["urn:example:login-hint-token"]
    end

    test "omits the logout and session-management metadata when disabled" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "end_session_endpoint")
      refute Map.has_key?(body, "backchannel_logout_supported")
      refute Map.has_key?(body, "backchannel_logout_session_supported")
      refute Map.has_key?(body, "frontchannel_logout_supported")
      refute Map.has_key?(body, "frontchannel_logout_session_supported")
      refute Map.has_key?(body, "check_session_iframe")
    end

    test "logout without a logout_session_store advertises neither logout channel's support flags" do
      host =
        host_config(
          logout: [enabled: true],
          terminate_session: fn conn, _ctx -> {:ok, conn} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["end_session_endpoint"] == "#{@issuer}/oauth/end_session"
      refute Map.has_key?(body, "backchannel_logout_supported")
      refute Map.has_key?(body, "frontchannel_logout_supported")
      refute Map.has_key?(body, "frontchannel_logout_session_supported")
    end

    test "scopes_supported includes the reserved openid scope (OIDC Core §3.1.2.1)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert "openid" in body["scopes_supported"]
      assert "profile" in body["scopes_supported"]
      assert "email" in body["scopes_supported"]
    end

    test "advertises the configured claims catalog (OIDC Discovery §3)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["claims_supported"] == ["sub", "name", "email"]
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

    test "advertises only the client-auth methods the token endpoint accepts (RFC 8414)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_methods_supported"] ==
               ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"]

      assert body["revocation_endpoint_auth_methods_supported"] ==
               body["token_endpoint_auth_methods_supported"]
    end

    test "advertises the query and JARM response modes (JARM §2.3 / §5.4)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["response_modes_supported"] ==
               ["query", "form_post", "jwt", "query.jwt", "fragment.jwt", "form_post.jwt"]
    end

    test "advertises authorization_signing_alg_values_supported matching the ID Token algs" do
      # JARM responses are signed with the same key as ID Tokens.
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["authorization_signing_alg_values_supported"] ==
               body["id_token_signing_alg_values_supported"]
    end

    test "advertises the introspection endpoint, its auth methods, and signing algs (RFC 7662 / 9701)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["introspection_endpoint"] == "#{@issuer}/oauth/introspect"
      methods = body["introspection_endpoint_auth_methods_supported"]
      assert is_list(methods)
      refute "none" in methods

      assert body["introspection_endpoint_auth_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]

      assert body["introspection_signing_alg_values_supported"] ==
               body["id_token_signing_alg_values_supported"]
    end

    test "advertises configured token endpoint auth methods" do
      host = host_config(token_endpoint_auth_methods_supported: ["private_key_jwt"])

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_methods_supported"] == ["private_key_jwt"]
      assert body["revocation_endpoint_auth_methods_supported"] == ["private_key_jwt"]
      assert body["revocation_endpoint_auth_signing_alg_values_supported"] == host.client_auth_signing_algs
    end

    test "advertises legacy and exact Ed25519 client-assertion identifiers by default" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["token_endpoint_auth_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]

      assert body["introspection_endpoint_auth_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]
    end

    test "advertises when pushed authorization requests are required" do
      host = host_config(require_pushed_authorization_requests: true)

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["require_pushed_authorization_requests"] == true
    end

    test "advertises request_parameter_supported=true when the host can resolve client JWKS" do
      # JAR support exists only when a client's trusted JWKS is resolvable
      # (a :client_jwks callback here), so discovery tracks actual capability.
      host = host_config(client_jwks: fn _client -> %{"keys" => []} end)
      body = call_show(host, protocol_config()) |> decode_body()

      assert body["request_parameter_supported"] == true
    end

    test "advertises request_parameter_supported=false without request-object capability" do
      # No :client_jwks (and no :client_store) means no client can use a signed
      # request object, so the OP must not advertise JAR support it cannot honour.
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["request_parameter_supported"] == false
    end

    test "advertises request_uri_parameter_supported=false (OIDC Discovery §3 / Core §6.2)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["request_uri_parameter_supported"] == false
    end

    test "advertises request_object_signing_alg_values_supported when JAR is supported (RFC 9101 §10.5)" do
      # Default policy leaves accepted_algs unset, so the verifier default
      # (PS256, ES256, EdDSA over Ed25519, and exact Ed25519) is advertised -
      # but only when request objects are actually supported.
      host = host_config(client_jwks: fn _client -> %{"keys" => []} end)
      body = call_show(host, protocol_config()) |> decode_body()

      assert body["request_object_signing_alg_values_supported"] ==
               ["PS256", "ES256", "EdDSA", "Ed25519"]
    end

    test "omits request_object_signing_alg_values_supported without request-object capability" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "request_object_signing_alg_values_supported")
    end

    test "omits require_signed_request_object under the default policy (RFC 9101 §10.5)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "require_signed_request_object")
    end

    test "advertises require_signed_request_object=true under the FAPI Message Signing policy" do
      # A required-request-object policy needs :client_jwks (enforced at boot),
      # so this coherently pairs with request_parameter_supported: true - the OP
      # never advertises "JAR required" while also saying JAR is unsupported.
      host =
        host_config(
          request_object_policy: Policy.fapi_message_signing(),
          client_jwks: fn _client -> %{"keys" => []} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["require_signed_request_object"] == true
      assert body["request_parameter_supported"] == true
    end

    test "advertises claims_parameter_supported=false by default (OIDC Discovery §3)" do
      body = call_show(host_config(), protocol_config()) |> decode_body()

      assert body["claims_parameter_supported"] == false
    end

    test "advertises claims_parameter_supported=true when the host enables it (OIDC Core §5.5)" do
      body =
        call_show(host_config(claims_parameter_supported: true), protocol_config())
        |> decode_body()

      assert body["claims_parameter_supported"] == true
    end

    test "advertises acr_values_supported only when the host configures them (OIDC Discovery §3)" do
      default = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(default, "acr_values_supported")

      configured =
        call_show(
          host_config(acr_values_supported: ["urn:mace:incommon:iap:silver", "phr"]),
          protocol_config()
        )
        |> decode_body()

      assert configured["acr_values_supported"] ==
               ["urn:mace:incommon:iap:silver", "phr"]
    end

    test "advertises ui_locales_supported only when the host configures them (OIDC Discovery §3)" do
      default = call_show(host_config(), protocol_config()) |> decode_body()
      refute Map.has_key?(default, "ui_locales_supported")

      configured =
        call_show(host_config(ui_locales_supported: ["en-US", "de-DE"]), protocol_config())
        |> decode_body()

      assert configured["ui_locales_supported"] == ["en-US", "de-DE"]
    end

    test "synthesises an openid-only scope catalog when none are configured (OIDC Core §3.1.2.1)" do
      body = call_show(host_config(scopes_supported: []), protocol_config()) |> decode_body()

      # An OpenID Provider MUST support the openid scope, so the core builder
      # advertises it even when the host configures no other scopes.
      assert body["scopes_supported"] == ["openid"]
    end

    test "derives the required authorization_endpoint when the host does not override it" do
      body =
        call_show(host_config(authorization_endpoint: nil), protocol_config()) |> decode_body()

      assert body["authorization_endpoint"] == "#{@issuer}/oauth/authorize"
    end

    test "omits userinfo_endpoint when the host does not supply one" do
      body = call_show(host_config(userinfo_endpoint: nil), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "userinfo_endpoint")
    end

    test "advertises a derived userinfo endpoint while the local route is enabled" do
      config = host_config(userinfo_endpoint: :derived)
      body = call_show(config, protocol_config()) |> decode_body()

      assert body["userinfo_endpoint"] == Config.userinfo_endpoint_url(config)
    end

    test "suppresses a derived endpoint using Phoenix path-segment equivalence" do
      for local_path <- [
            "/oauth/userinfo",
            "/oauth/userinfo/",
            "/oauth//userinfo",
            "//oauth/userinfo"
          ] do
        body =
          call_show(
            host_config(userinfo_endpoint: :derived),
            protocol_config(),
            local_userinfo_route(local_path)
          )
          |> decode_body()

        refute Map.has_key?(body, "userinfo_endpoint")
      end

      for userinfo_path <- [
            "/oauth/userinfo/",
            "/oauth//userinfo",
            "/oauth/%75serinfo"
          ] do
        body =
          call_show(
            host_config(userinfo_endpoint: :derived, userinfo_path: userinfo_path),
            protocol_config(),
            local_userinfo_route("/oauth/userinfo")
          )
          |> decode_body()

        refute Map.has_key?(body, "userinfo_endpoint")
      end

      assert_raise ArgumentError, ~r/:userinfo_path must be an absolute path/, fn ->
        host_config(userinfo_endpoint: :derived, userinfo_path: "/oauth/userinfo?aud=api")
      end
    end

    test "keeps static route bytes and dot segments significant just as Phoenix dispatch does" do
      config = host_config(userinfo_endpoint: :derived)

      for local_path <- [
            "/oauth/%75serinfo",
            "/oauth/unused/../userinfo",
            "/./oauth/userinfo"
          ] do
        body =
          call_show(
            config,
            protocol_config(),
            local_userinfo_route(local_path)
          )
          |> decode_body()

        assert body["userinfo_endpoint"] == Config.userinfo_endpoint_url(config)
      end

      encoded_static =
        host_config(
          userinfo_endpoint: :derived,
          userinfo_path: "/oauth/%2575serinfo"
        )

      body =
        call_show(
          encoded_static,
          protocol_config(),
          local_userinfo_route("/oauth/%75serinfo")
        )
        |> decode_body()

      refute Map.has_key?(body, "userinfo_endpoint")

      dot_path =
        host_config(
          userinfo_endpoint: :derived,
          userinfo_path: "/oauth/unused/%2E%2E/userinfo"
        )

      body =
        call_show(dot_path, protocol_config(), local_userinfo_route("/oauth/userinfo"))
        |> decode_body()

      assert body["userinfo_endpoint"] == Config.userinfo_endpoint_url(dot_path)
    end

    test "uses the actual prefixed local userinfo path recorded by the router" do
      config =
        host_config(
          userinfo_endpoint: :derived,
          oauth_path_prefix: "/auth/oauth"
        )

      body =
        call_show(
          config,
          protocol_config(),
          local_userinfo_route("/auth/oauth/userinfo")
        )
        |> decode_body()

      refute Map.has_key?(body, "userinfo_endpoint")
    end

    test "uses realized dynamic surrounding-scope segments" do
      for {scope_path, userinfo_path} <- [
            {"acme", "/acme/oauth/userinfo"},
            {"acme@example", "/acme@example/oauth/userinfo"},
            {"acme%40example", "/acme%40example/oauth/userinfo"},
            {"acme%2Ffoo", "/acme%2Ffoo/oauth/userinfo"}
          ] do
        body =
          call_show(
            host_config(userinfo_endpoint: :derived, userinfo_path: userinfo_path),
            protocol_config(),
            local_userinfo_route("/oauth/userinfo"),
            %{},
            "/#{scope_path}/.well-known/openid-configuration"
          )
          |> decode_body()

        refute Map.has_key?(body, "userinfo_endpoint")
      end
    end

    test "does not collapse an encoded dynamic-scope slash into a path separator" do
      config =
        host_config(
          userinfo_endpoint: :derived,
          userinfo_path: "/acme/foo/oauth/userinfo"
        )

      body =
        call_show(
          config,
          protocol_config(),
          local_userinfo_route("/oauth/userinfo"),
          %{},
          "/acme%2Ffoo/.well-known/openid-configuration"
        )
        |> decode_body()

      assert body["userinfo_endpoint"] == Config.userinfo_endpoint_url(config)
    end

    test "does not suppress a derived endpoint for a different realized dynamic scope" do
      config =
        host_config(
          userinfo_endpoint: :derived,
          userinfo_path: "/beta/oauth/userinfo"
        )

      body =
        call_show(
          config,
          protocol_config(),
          local_userinfo_route("/oauth/userinfo"),
          %{},
          "/acme/.well-known/openid-configuration"
        )
        |> decode_body()

      assert body["userinfo_endpoint"] == Config.userinfo_endpoint_url(config)
    end

    test "preserves every explicit host UserInfo declaration when the bundled route is disabled" do
      for external <- [
            "https://issuer.example/oauth/userinfo",
            "https://ISSUER.EXAMPLE:443/oauth/userinfo?aud=api",
            "https://claims.example/userinfo",
            "https://issuer.example/external/userinfo",
            "https://issuer.example//external/oauth/userinfo"
          ] do
        body =
          call_show(
            host_config(userinfo_endpoint: external),
            protocol_config(),
            local_userinfo_route("/oauth/userinfo")
          )
          |> decode_body()

        assert body["userinfo_endpoint"] == external
      end
    end

    test "suppresses a derived endpoint on an issuer with a non-default port" do
      body =
        call_show(
          host_config(issuer: "https://issuer.example:8443", userinfo_endpoint: :derived),
          protocol_config(),
          local_userinfo_route("/oauth/userinfo")
        )
        |> decode_body()

      refute Map.has_key?(body, "userinfo_endpoint")
    end

    test "omits claims_supported when none are configured" do
      body = call_show(host_config(claims_supported: []), protocol_config()) |> decode_body()

      refute Map.has_key?(body, "claims_supported")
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

    test "advertises endpoint URLs under a custom :oauth_path_prefix" do
      host =
        host_config(
          oauth_path_prefix: "/mcp/oauth",
          registration_enabled: true,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          register_client: fn _ -> {:error, :unsupported} end
        )

      body = call_show(host, protocol_config()) |> decode_body()

      assert body["revocation_endpoint"] == "#{@issuer}/mcp/oauth/revoke"
      assert body["pushed_authorization_request_endpoint"] == "#{@issuer}/mcp/oauth/par"
      assert body["registration_endpoint"] == "#{@issuer}/mcp/oauth/register"
      # authorization_endpoint / userinfo_endpoint stay host-supplied and are
      # not relocated by the prefix.
      assert body["authorization_endpoint"] == @authorization_endpoint
      assert body["userinfo_endpoint"] == @userinfo_endpoint
      assert body["jwks_uri"] == "#{@issuer}/.well-known/jwks.json"
    end

    test "marks the response publicly cacheable (OIDC Discovery §4)" do
      conn = call_show(host_config(), protocol_config())

      assert get_resp_header(conn, "cache-control") == ["public, max-age=3600"]
    end

    test "fails closed when the host config is not installed on the conn" do
      conn =
        conn(:get, "/.well-known/openid-configuration")
        |> put_private(:attesto_protocol_config, protocol_config())

      assert_raise ArgumentError, fn -> OpenIDConfigurationController.show(conn, %{}) end
    end

    test "fails closed when the protocol config is not installed on the conn" do
      conn =
        conn(:get, "/.well-known/openid-configuration")
        |> put_private(:attesto_phoenix_config, host_config())

      assert_raise RuntimeError, fn -> OpenIDConfigurationController.show(conn, %{}) end
    end
  end

  defmodule StubRepo do
    @moduledoc false
  end
end
