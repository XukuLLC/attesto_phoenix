defmodule AttestoPhoenix.RouterTest do
  @moduledoc """
  Tests for the `attesto_routes/1` router macro: the mounted route table, the
  optional `:prefix` and `:registration` toggles, and `:pipeline` wiring.
  """

  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.PrincipalKind
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.AuthorizeController
  alias AttestoPhoenix.Controller.BackchannelAuthenticationController
  alias AttestoPhoenix.Controller.CheckSessionController
  alias AttestoPhoenix.Controller.CORSController
  alias AttestoPhoenix.Controller.DeviceAuthorizationController
  alias AttestoPhoenix.Controller.DeviceVerificationController
  alias AttestoPhoenix.Controller.DiscoveryController
  alias AttestoPhoenix.Controller.EndSessionController
  alias AttestoPhoenix.Controller.EntityConfigurationController
  alias AttestoPhoenix.Controller.IntrospectionController
  alias AttestoPhoenix.Controller.JWKSController
  alias AttestoPhoenix.Controller.OpenIDConfigurationController
  alias AttestoPhoenix.Controller.PARController
  alias AttestoPhoenix.Controller.PresentationRequestController
  alias AttestoPhoenix.Controller.PresentationResponseController
  alias AttestoPhoenix.Controller.ProtectedResourceController
  alias AttestoPhoenix.Controller.RegistrationController
  alias AttestoPhoenix.Controller.RevocationController
  alias AttestoPhoenix.Controller.TokenController
  alias AttestoPhoenix.Controller.UserinfoController
  alias Phoenix.Router.NoRouteError
  alias Phoenix.Router.Route
  alias Plug.Conn.WrapperError

  @federation_path "/.well-known/openid-federation"

  defmodule StubKeystore do
    @moduledoc false
    def signing_pem, do: "unused"
    def verification_pems, do: ["unused"]
  end

  defmodule HostUserInfoPlug do
    @moduledoc false
    @behaviour Plug

    @impl true
    def init(opts), do: opts

    @impl true
    def call(conn, _opts), do: Plug.Conn.send_resp(conn, 204, "")
  end

  defmodule DefaultRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes()
    end
  end

  defmodule RegistrationRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(registration: true)
    end
  end

  defmodule RegistrationCreateDeleteRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    attesto_routes(registration: true, registration_read: false, registration_update: false)
  end

  defmodule RegistrationWithoutReadRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :registration_protocol do
      plug :accepts, ["json"]
    end

    attesto_routes(
      prefix: "/auth",
      route_pipelines: [protocol: :registration_protocol],
      registration: true,
      registration_read: false
    )
  end

  defmodule RegistrationWithoutUpdateRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    attesto_routes(prefix: "/auth", registration: true, registration_update: false)
  end

  defmodule FederationRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(prefix: "/auth", federation: true)
    end
  end

  defmodule PrefixedRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(prefix: "/auth", registration: true)
    end
  end

  defmodule PipelineRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_server do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(pipeline: :oauth_server)
    end
  end

  defmodule LegacyAllFeaturesRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_server do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(
        pipeline: :oauth_server,
        registration: true,
        device: true,
        ciba: true,
        logout: true,
        session_management: true
      )
    end
  end

  defmodule ClassPipelineRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_common do
      plug :accepts, ["json"]
    end

    pipeline :oauth_metadata do
      plug :accepts, ["json"]
    end

    pipeline :oauth_interactive do
      plug :accepts, ["html"]
    end

    pipeline :oauth_protocol do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(
        pipeline: :oauth_common,
        route_pipelines: [
          metadata: :oauth_metadata,
          interactive: [:oauth_interactive, :oauth_common],
          protocol: [:oauth_protocol, :oauth_common]
        ],
        registration: true,
        device: true,
        ciba: true,
        logout: true,
        session_management: true
      )
    end
  end

  defmodule PrefixedOverrideRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_common do
      plug :accepts, ["json"]
    end

    pipeline :oauth_interactive do
      plug :accepts, ["html"]
    end

    scope "/" do
      attesto_routes(
        prefix: "/mcp",
        pipeline: :oauth_common,
        route_pipelines: [interactive: [:oauth_interactive, :oauth_common]],
        protected_resource_paths: ["/mcp/alpha"],
        protected_resource_root: false
      )
    end
  end

  defmodule EmptyMetadataPipelineRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_common do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(
        pipeline: :oauth_common,
        route_pipelines: [metadata: []]
      )
    end
  end

  defmodule ProtocolRoutesOmittedRouter do
    @moduledoc false
    use Phoenix.Router
    use AttestoPhoenix.Router

    attesto_routes(par: false, revocation: false, introspection: false)
  end

  defmodule ClassPipelineProtocolRoutesOmittedRouter do
    @moduledoc false
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_protocol do
      plug :accepts, ["json"]
    end

    attesto_routes(route_pipelines: [protocol: :oauth_protocol], par: false, userinfo: false)
  end

  defmodule UserInfoDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(userinfo: false)
    end
  end

  defmodule PrefixedUserInfoDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(prefix: "/auth", userinfo: false)
    end
  end

  defmodule ScopedUserInfoDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/tenant" do
      attesto_routes(userinfo: false)
    end
  end

  defmodule DynamicScopedUserInfoDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/:tenant" do
      attesto_routes(userinfo: false)
    end
  end

  defmodule EscapedColonPrefixUserInfoDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(prefix: "/org\\:tenant", userinfo: false)
    end
  end

  defmodule ForwardedUserInfoDisabledRouter do
    use Phoenix.Router

    alias AttestoPhoenix.RouterTest.UserInfoDisabledRouter

    forward "/gateway", UserInfoDisabledRouter
  end

  defmodule SamePathHostRemountRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    alias AttestoPhoenix.RouterTest.HostUserInfoPlug

    scope "/" do
      attesto_routes(userinfo: false)
      get "/oauth/userinfo", HostUserInfoPlug, []
    end
  end

  defmodule OpenIDConfigurationDisabledRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(openid_configuration: false)
    end
  end

  previous_router_host_config = Application.compile_env(:attesto_phoenix, Config, :missing)
  Application.put_env(:attesto_phoenix, Config, openid_provider: false)

  defmodule CapabilityInteractionRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :oauth_metadata do
      plug :accepts, ["json"]
    end

    pipeline :oauth_interactive do
      plug :accepts, ["html"]
    end

    pipeline :oauth_protocol do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(
        route_pipelines: [
          metadata: :oauth_metadata,
          interactive: :oauth_interactive,
          protocol: :oauth_protocol
        ],
        registration: true,
        device: true,
        ciba: true,
        logout: true,
        session_management: true,
        userinfo: false,
        openid_configuration: false
      )
    end
  end

  case previous_router_host_config do
    :missing -> Application.delete_env(:attesto_phoenix, Config)
    config -> Application.put_env(:attesto_phoenix, Config, config)
  end

  defmodule LogoutRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(logout: true, session_management: true)
    end
  end

  defmodule PresentationRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(presentation: true)
    end
  end

  defmodule CredentialLoggingRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(
        credential_issuance: true,
        presentation: true,
        status_list: true,
        federation: true
      )
    end
  end

  defmodule ClassedCredentialLoggingRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(
        route_pipelines: [metadata: [], interactive: [], protocol: []],
        credential_issuance: true,
        presentation: true,
        status_list: true,
        federation: true
      )
    end
  end

  defmodule PrefixedPresentationRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :wallet_protocol do
      plug :accepts, ["json"]
    end

    scope "/" do
      attesto_routes(
        prefix: "/verifier",
        route_pipelines: [protocol: :wallet_protocol],
        presentation: true
      )
    end
  end

  defmodule ProtectedResourcePathRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      # A bare "mcp" normalizes to "/mcp" (leading slash inserted).
      attesto_routes(protected_resource_paths: ["mcp"])
    end
  end

  defmodule ProtectedResourceRootlessRouter do
    use Phoenix.Router
    use AttestoPhoenix.Router

    scope "/" do
      attesto_routes(protected_resource_root: false, protected_resource_paths: ["/mcp"])
    end
  end

  # `Phoenix.Router.routes/1` returns a list of route maps; find the one for a
  # given verb + path so a test can assert presence or inspect its pipeline.
  defp find_route(router, method, path) do
    router
    |> Phoenix.Router.routes()
    |> Enum.find(fn r -> r.verb == method and r.path == path end)
  end

  defp route_pipeline(router, method, path) do
    router
    |> Phoenix.Router.route_info(method |> Atom.to_string() |> String.upcase(), path, "localhost")
    |> Map.fetch!(:pipe_through)
  end

  defp route_signature(router) do
    router
    |> Phoenix.Router.routes()
    |> Enum.map(fn route ->
      {
        route.verb,
        route.path,
        route.plug,
        route.plug_opts,
        route.helper,
        route.metadata,
        route_pipeline(router, route.verb, route.path)
      }
    end)
  end

  defp prepared_route_conn(router, method, path) do
    segments = String.split(path, "/", trim: true)
    verb = method |> Atom.to_string() |> String.upcase()

    match =
      case router.__match_route__(verb, segments, "localhost") do
        :error -> router.__match_route__(segments, verb, "localhost")
        match -> match
      end

    {metadata, prepare, _pipeline, _dispatch} =
      match

    conn = Plug.Test.conn(method, path)

    # Phoenix 1.7 returns a prepare closure; 1.8.17 returns data that
    # Phoenix.Router.Route.prepare/3 applies, as its own dispatcher does.
    if is_function(prepare, 2),
      do: prepare.(conn, metadata),
      else: Route.prepare(conn, metadata, prepare)
  end

  defp metadata_config(overrides) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://api.example",
          keystore: StubKeystore,
          repo: __MODULE__.StubRepo,
          load_client: fn _client_id -> {:error, :not_found} end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _client, _secret -> false end,
          load_principal: fn _subject -> {:error, :not_found} end,
          openid_provider: true
        ],
        overrides
      )
    )
  end

  defp configured_conn(method, path, config) do
    protocol_config =
      Config.to_attesto_config(config,
        principal_kinds: [
          PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
        ]
      )

    method
    |> conn(path)
    |> put_private(:attesto_phoenix_config, config)
    |> put_private(:attesto_protocol_config, protocol_config)
  end

  defp dispatch_metadata(router, path, config) do
    response = router.call(configured_conn(:get, path, config), [])
    {response, JSON.decode!(response.resp_body)}
  end

  describe "attesto_routes/1 par, revocation and introspection controls" do
    @omittable_members ~w(
      pushed_authorization_request_endpoint
      revocation_endpoint
      revocation_endpoint_auth_methods_supported
      introspection_endpoint
      introspection_endpoint_auth_methods_supported
      introspection_signing_alg_values_supported
    )

    test "the default router mounts and advertises all three" do
      for path <- ["/oauth/par", "/oauth/revoke", "/oauth/introspect"] do
        assert find_route(DefaultRouter, :post, path)
      end

      config = metadata_config(openid_provider: true)

      for path <- ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"] do
        {_conn, metadata} = dispatch_metadata(DefaultRouter, path, config)
        assert metadata["pushed_authorization_request_endpoint"] == "https://issuer.example/oauth/par"
        assert metadata["revocation_endpoint"] == "https://issuer.example/oauth/revoke"
        assert metadata["introspection_endpoint"] == "https://issuer.example/oauth/introspect"
      end
    end

    test "false omits each route and both metadata documents drop its members" do
      for path <- ["/oauth/par", "/oauth/revoke", "/oauth/introspect"] do
        refute find_route(ProtocolRoutesOmittedRouter, :post, path)
      end

      assert find_route(ProtocolRoutesOmittedRouter, :post, "/oauth/token")
      config = metadata_config(openid_provider: true)

      for path <- ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"] do
        {conn, metadata} = dispatch_metadata(ProtocolRoutesOmittedRouter, path, config)
        assert conn.status == 200

        for member <- @omittable_members do
          refute Map.has_key?(metadata, member), "#{path} still advertises #{member}"
        end

        refute Enum.any?(Map.keys(metadata), &String.starts_with?(&1, ["revocation_", "introspection_"]))
        assert metadata["token_endpoint"] == "https://issuer.example/oauth/token"
      end
    end

    test "one omitted route leaves the others advertised, alongside userinfo: false" do
      refute find_route(ClassPipelineProtocolRoutesOmittedRouter, :post, "/oauth/par")
      assert find_route(ClassPipelineProtocolRoutesOmittedRouter, :post, "/oauth/revoke")
      config = metadata_config(openid_provider: true)

      {_conn, metadata} =
        dispatch_metadata(ClassPipelineProtocolRoutesOmittedRouter, "/.well-known/openid-configuration", config)

      refute Map.has_key?(metadata, "pushed_authorization_request_endpoint")
      refute Map.has_key?(metadata, "userinfo_endpoint")
      assert metadata["revocation_endpoint"] == "https://issuer.example/oauth/revoke"
    end

    test "par: false with required PAR raises on the metadata and authorization routes" do
      config = metadata_config(openid_provider: true, require_pushed_authorization_requests: true)

      for path <- ["/.well-known/oauth-authorization-server", "/.well-known/openid-configuration", "/oauth/authorize"] do
        %WrapperError{reason: error} =
          assert_raise WrapperError, fn ->
            ProtocolRoutesOmittedRouter.call(configured_conn(:get, path, config), [])
          end

        assert %ArgumentError{message: message} = error
        assert message =~ "par: false"
        assert message =~ "require_pushed_authorization_requests: true"
      end

      {conn, metadata} = dispatch_metadata(DefaultRouter, "/.well-known/oauth-authorization-server", config)
      assert conn.status == 200
      assert metadata["require_pushed_authorization_requests"] == true
    end

    test "a non-boolean control is refused at compile time" do
      assert_raise ArgumentError, ~r/route-mount control :par must expand at compile time to true or false/, fn ->
        Code.compile_string("""
        defmodule AttestoPhoenix.RouterTest.BadParControlRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router
          attesto_routes(par: :no)
        end
        """)
      end
    end
  end

  describe "attesto_routes/1" do
    test "mounts the discovery document at the well-known path" do
      assert find_route(DefaultRouter, :get, "/.well-known/oauth-authorization-server")
    end

    test "mounts the OpenID Provider configuration at the well-known path" do
      route = find_route(DefaultRouter, :get, "/.well-known/openid-configuration")
      assert route
      assert route.plug == OpenIDConfigurationController
    end

    test "mounts the JWKS document at the well-known path" do
      assert find_route(DefaultRouter, :get, "/.well-known/jwks.json")
    end

    test "mounts the authorization endpoint at both GET and POST (OIDC Core §3.1.2.1)" do
      get_route = find_route(DefaultRouter, :get, "/oauth/authorize")
      post_route = find_route(DefaultRouter, :post, "/oauth/authorize")

      assert get_route
      assert post_route
      assert get_route.plug == AuthorizeController
      assert post_route.plug == AuthorizeController
    end

    test "mounts the token endpoint" do
      assert find_route(DefaultRouter, :post, "/oauth/token")
    end

    test "mounts the pushed authorization request endpoint" do
      route = find_route(DefaultRouter, :post, "/oauth/par")
      assert route
      assert route.plug == PARController
    end

    test "mounts the UserInfo endpoint at both GET and POST (OIDC Core §5.3.1)" do
      get_route = find_route(DefaultRouter, :get, "/oauth/userinfo")
      post_route = find_route(DefaultRouter, :post, "/oauth/userinfo")

      assert get_route
      assert post_route
      assert get_route.plug == UserinfoController
      assert post_route.plug == UserinfoController
    end

    test "UserInfo and OpenID configuration are independently controllable" do
      refute find_route(UserInfoDisabledRouter, :get, "/oauth/userinfo")
      refute find_route(UserInfoDisabledRouter, :post, "/oauth/userinfo")

      assert find_route(
               UserInfoDisabledRouter,
               :get,
               "/.well-known/openid-configuration"
             )

      refute find_route(
               OpenIDConfigurationDisabledRouter,
               :get,
               "/.well-known/openid-configuration"
             )

      assert find_route(OpenIDConfigurationDisabledRouter, :get, "/oauth/userinfo")
      assert find_route(OpenIDConfigurationDisabledRouter, :post, "/oauth/userinfo")
    end

    test "userinfo opt-out marks the retained Provider Metadata route without changing the default route" do
      disabled =
        prepared_route_conn(
          UserInfoDisabledRouter,
          :get,
          "/.well-known/openid-configuration"
        )

      default =
        prepared_route_conn(
          DefaultRouter,
          :get,
          "/.well-known/openid-configuration"
        )

      prefixed =
        prepared_route_conn(
          PrefixedUserInfoDisabledRouter,
          :get,
          "/.well-known/openid-configuration"
        )

      scoped =
        prepared_route_conn(
          ScopedUserInfoDisabledRouter,
          :get,
          "/tenant/.well-known/openid-configuration"
        )

      dynamic =
        prepared_route_conn(
          DynamicScopedUserInfoDisabledRouter,
          :get,
          "/acme/.well-known/openid-configuration"
        )

      assert disabled.private.attesto_phoenix_local_userinfo_route ==
               {["oauth", "userinfo"], 2}

      assert prefixed.private.attesto_phoenix_local_userinfo_route ==
               {["auth", "oauth", "userinfo"], 2}

      assert scoped.private.attesto_phoenix_local_userinfo_route ==
               {["oauth", "userinfo"], 2}

      assert dynamic.private.attesto_phoenix_local_userinfo_route ==
               {["oauth", "userinfo"], 2}

      assert dynamic.path_params == %{"tenant" => "acme"}
      refute Map.has_key?(default.private, :attesto_phoenix_local_userinfo_route)
    end

    test "full router dispatch carries the UserInfo marker into Provider Metadata" do
      cases = [
        {UserInfoDisabledRouter, "/.well-known/openid-configuration", []},
        {PrefixedUserInfoDisabledRouter, "/.well-known/openid-configuration", [oauth_path_prefix: "/auth/oauth"]},
        {ScopedUserInfoDisabledRouter, "/tenant/.well-known/openid-configuration",
         [userinfo_path: "/tenant/oauth/userinfo"]},
        {DynamicScopedUserInfoDisabledRouter, "/acme/.well-known/openid-configuration",
         [userinfo_path: "/acme/oauth/userinfo"]},
        {EscapedColonPrefixUserInfoDisabledRouter, "/.well-known/openid-configuration",
         [oauth_path_prefix: "/org:tenant/oauth"]},
        {ForwardedUserInfoDisabledRouter, "/gateway/.well-known/openid-configuration",
         [userinfo_path: "/gateway/oauth/userinfo"]}
      ]

      for {router, path, overrides} <- cases do
        config = metadata_config([userinfo_endpoint: :derived] ++ overrides)
        {response, body} = dispatch_metadata(router, path, config)

        assert response.status == 200, "unexpected metadata status for #{inspect(router)}"

        refute Map.has_key?(body, "userinfo_endpoint"),
               "derived endpoint was retained for #{inspect(router)}"
      end
    end

    test "a host remount at the canonical UserInfo path remains live and advertised" do
      endpoint = "https://issuer.example/oauth/userinfo"
      config = metadata_config(userinfo_endpoint: endpoint)

      {metadata_response, body} =
        dispatch_metadata(
          SamePathHostRemountRouter,
          "/.well-known/openid-configuration",
          config
        )

      assert metadata_response.status == 200
      assert body["userinfo_endpoint"] == endpoint

      userinfo_response = SamePathHostRemountRouter.call(conn(:get, "/oauth/userinfo"), [])
      assert userinfo_response.status == 204
    end

    test "disabling Provider Metadata leaves RFC 8414 dispatch unchanged" do
      config = metadata_config(userinfo_endpoint: :derived)
      rfc8414_path = "/.well-known/oauth-authorization-server"

      {default_response, default_body} = dispatch_metadata(DefaultRouter, rfc8414_path, config)

      {disabled_response, disabled_body} =
        dispatch_metadata(OpenIDConfigurationDisabledRouter, rfc8414_path, config)

      assert default_response.status == 200
      assert disabled_response.status == 200
      assert disabled_body == default_body

      assert_raise NoRouteError, fn ->
        OpenIDConfigurationDisabledRouter.call(
          configured_conn(:get, "/.well-known/openid-configuration", config),
          []
        )
      end
    end

    test "route-mount opt-outs compose mechanically with existing optional routes and route classes" do
      # This is macro-expansion coverage, not a claim that every combination of
      # OIDC feature routes and omitted Provider Metadata is a conformant
      # deployment; the public route docs spell out that runtime obligation.
      refute find_route(CapabilityInteractionRouter, :get, "/.well-known/openid-configuration")
      refute find_route(CapabilityInteractionRouter, :get, "/oauth/userinfo")
      refute find_route(CapabilityInteractionRouter, :post, "/oauth/userinfo")

      assert route_pipeline(
               CapabilityInteractionRouter,
               :get,
               "/.well-known/oauth-authorization-server"
             ) == [:oauth_metadata]

      assert route_pipeline(CapabilityInteractionRouter, :get, "/oauth/authorize") == [
               :oauth_interactive
             ]

      for {method, path} <- [
            {:post, "/oauth/token"},
            {:post, "/oauth/par"},
            {:post, "/oauth/revoke"},
            {:post, "/oauth/introspect"},
            {:post, "/oauth/register"},
            {:post, "/oauth/device_authorization"},
            {:post, "/oauth/bc-authorize"}
          ] do
        assert route_pipeline(CapabilityInteractionRouter, method, path) == [:oauth_protocol]
      end

      for {method, path} <- [
            {:get, "/oauth/device_verification"},
            {:get, "/oauth/end_session"},
            {:get, "/oauth/check_session"}
          ] do
        assert route_pipeline(CapabilityInteractionRouter, method, path) == [:oauth_interactive]
      end
    end

    test "mounts the revocation endpoint" do
      assert find_route(DefaultRouter, :post, "/oauth/revoke")
    end

    test "does not mount registration by default" do
      refute find_route(DefaultRouter, :post, "/oauth/register")
      refute find_route(DefaultRouter, :get, "/oauth/register/:client_id")
      refute find_route(DefaultRouter, :put, "/oauth/register/:client_id")
      refute find_route(DefaultRouter, :delete, "/oauth/register/:client_id")
    end

    test "mounts the root Entity Configuration only when federation is enabled" do
      refute find_route(DefaultRouter, :get, @federation_path)

      route = find_route(FederationRouter, :get, @federation_path)
      assert route.plug == EntityConfigurationController
      assert route.plug_opts == :show
      refute find_route(FederationRouter, :get, "/auth" <> @federation_path)
    end

    test "mounts registration when enabled" do
      assert find_route(RegistrationRouter, :post, "/oauth/register")
      assert find_route(RegistrationRouter, :get, "/oauth/register/:client_id")
      assert find_route(RegistrationRouter, :put, "/oauth/register/:client_id")
      assert find_route(RegistrationRouter, :delete, "/oauth/register/:client_id")
    end

    test "read and update can both be omitted while create and delete remain mounted" do
      assert find_route(RegistrationCreateDeleteRouter, :post, "/oauth/register")
      assert find_route(RegistrationCreateDeleteRouter, :delete, "/oauth/register/:client_id")
      refute find_route(RegistrationCreateDeleteRouter, :get, "/oauth/register/:client_id")
      refute find_route(RegistrationCreateDeleteRouter, :put, "/oauth/register/:client_id")

      for method <- [:get, :put] do
        assert_raise NoRouteError, fn ->
          RegistrationCreateDeleteRouter.call(conn(method, "/oauth/register/client-123"), [])
        end
      end
    end

    test "read and update controls work independently with prefixes and class pipelines" do
      path = "/auth/oauth/register/:client_id"
      refute find_route(RegistrationWithoutReadRouter, :get, path)
      assert find_route(RegistrationWithoutReadRouter, :put, path)
      assert route_pipeline(RegistrationWithoutReadRouter, :put, path) == [:registration_protocol]
      assert find_route(RegistrationWithoutUpdateRouter, :get, path)
      refute find_route(RegistrationWithoutUpdateRouter, :put, path)

      for router <- [RegistrationWithoutReadRouter, RegistrationWithoutUpdateRouter] do
        assert find_route(router, :post, "/auth/oauth/register")
        assert find_route(router, :delete, path)
      end
    end

    test "a mounted PUT excludes an omitted GET from Allow even when its callback exists" do
      config =
        metadata_config(
          registration_enabled: true,
          register_client: fn attrs -> {:ok, attrs} end,
          consent: fn _conn, _request, subject -> {:consented, subject} end,
          load_client: fn "client-123" -> {:ok, %{}} end,
          client_registration_access_token_hash: fn _client -> Attesto.Secret.hash("registration-token") end,
          client_registration_metadata: fn _client -> %{} end,
          unregister_client: fn _client -> :ok end
        )

      response =
        :put
        |> configured_conn("/auth/oauth/register/client-123", config)
        |> Map.put(:scheme, :https)
        |> put_req_header("authorization", "Bearer registration-token")
        |> RegistrationWithoutReadRouter.call([])

      assert response.status == 405
      assert get_resp_header(response, "allow") == ["DELETE"]
    end

    test "mounts presentation routes only when independently enabled" do
      request_path = "/oauth" <> Config.presentation_request_tail() <> "/:id"
      response_path = "/oauth" <> Config.presentation_response_tail()

      refute find_route(DefaultRouter, :get, request_path)
      refute find_route(DefaultRouter, :post, response_path)

      request_route = find_route(PresentationRouter, :get, request_path)
      response_route = find_route(PresentationRouter, :post, response_path)

      assert request_route.plug == PresentationRequestController
      assert request_route.plug_opts == :show
      assert response_route.plug == PresentationResponseController
      assert response_route.plug_opts == :create
    end

    test "mounts the DC API page response route only with presentation enabled" do
      refute find_route(DefaultRouter, :post, "/oauth/presentation_response/:id")
      route = find_route(PresentationRouter, :post, "/oauth/presentation_response/:id")
      assert route.plug == PresentationResponseController
      assert route.plug_opts == :create_dc_api
      path = "/verifier/oauth/presentation_response/:id"
      assert find_route(PrefixedPresentationRouter, :post, path)
      assert route_pipeline(PrefixedPresentationRouter, :post, path) == [:wallet_protocol]
    end

    test "threads prefix and protocol pipeline through the presentation routes" do
      request_path = "/verifier/oauth" <> Config.presentation_request_tail() <> "/:id"
      response_path = "/verifier/oauth" <> Config.presentation_response_tail()

      assert find_route(PrefixedPresentationRouter, :get, request_path)
      assert find_route(PrefixedPresentationRouter, :post, response_path)
      assert route_pipeline(PrefixedPresentationRouter, :get, request_path) == [:wallet_protocol]
      assert route_pipeline(PrefixedPresentationRouter, :post, response_path) == [:wallet_protocol]
    end

    test "applies the prefix to the oauth endpoints" do
      assert find_route(PrefixedRouter, :get, "/auth/oauth/authorize")
      assert find_route(PrefixedRouter, :post, "/auth/oauth/authorize")
      assert find_route(PrefixedRouter, :post, "/auth/oauth/token")
      assert find_route(PrefixedRouter, :post, "/auth/oauth/par")
      assert find_route(PrefixedRouter, :post, "/auth/oauth/register")
      assert find_route(PrefixedRouter, :delete, "/auth/oauth/register/:client_id")
      assert find_route(PrefixedRouter, :get, "/auth/oauth/userinfo")
      assert find_route(PrefixedRouter, :post, "/auth/oauth/userinfo")
    end

    test "keeps the well-known documents at the root even with a prefix" do
      assert find_route(PrefixedRouter, :get, "/.well-known/oauth-authorization-server")
      assert find_route(PrefixedRouter, :get, "/.well-known/openid-configuration")
      assert find_route(PrefixedRouter, :get, "/.well-known/jwks.json")
    end

    test "with a pipeline pipes the mounted routes through the named pipeline" do
      info = Phoenix.Router.route_info(PipelineRouter, "POST", "/oauth/token", "localhost")
      assert info.pipe_through == [:oauth_server]
    end

    test "legacy pipeline applies identically to every generated route" do
      assert Enum.all?(Phoenix.Router.routes(LegacyAllFeaturesRouter), fn route ->
               route_pipeline(LegacyAllFeaturesRouter, route.verb, route.path) == [:oauth_server]
             end)
    end

    test "complete default route table keeps public metadata logging and suppresses credential parameters" do
      public_metadata = %{log: :debug}
      protected_metadata = %{log: false}

      assert route_signature(DefaultRouter) == [
               {:get, "/.well-known/oauth-authorization-server", DiscoveryController, :show, "discovery",
                public_metadata, []},
               {:options, "/.well-known/oauth-authorization-server", CORSController, :preflight, "cors",
                public_metadata, []},
               {:get, "/.well-known/openid-configuration", OpenIDConfigurationController, :show,
                "open_id_configuration", public_metadata, []},
               {:options, "/.well-known/openid-configuration", CORSController, :preflight, "cors", public_metadata, []},
               {:get, "/.well-known/jwks.json", JWKSController, :show, "jwks", public_metadata, []},
               {:options, "/.well-known/jwks.json", CORSController, :preflight, "cors", public_metadata, []},
               {:get, "/.well-known/oauth-protected-resource", ProtectedResourceController, :show, "protected_resource",
                public_metadata, []},
               {:options, "/.well-known/oauth-protected-resource", CORSController, :preflight, "cors", public_metadata,
                []},
               {:get, "/oauth/authorize", AuthorizeController, :authorize, "authorize", protected_metadata, []},
               {:post, "/oauth/authorize", AuthorizeController, :authorize, "authorize", protected_metadata, []},
               {:post, "/oauth/token", TokenController, :create, "token", protected_metadata, []},
               {:options, "/oauth/token", CORSController, :preflight, "cors", protected_metadata, []},
               {:post, "/oauth/par", PARController, :create, "par", protected_metadata, []},
               {:options, "/oauth/par", CORSController, :preflight, "cors", protected_metadata, []},
               {:post, "/oauth/revoke", RevocationController, :create, "revocation", protected_metadata, []},
               {:options, "/oauth/revoke", CORSController, :preflight, "cors", protected_metadata, []},
               {:post, "/oauth/introspect", IntrospectionController, :create, "introspection", protected_metadata, []},
               {:options, "/oauth/introspect", CORSController, :preflight, "cors", protected_metadata, []},
               {:get, "/oauth/userinfo", UserinfoController, :userinfo, "userinfo", protected_metadata, []},
               {:post, "/oauth/userinfo", UserinfoController, :userinfo, "userinfo", protected_metadata, []},
               {:options, "/oauth/userinfo", CORSController, :preflight, "cors", protected_metadata, []}
             ]
    end

    test "complete legacy all-feature route table suppresses credential parameters" do
      public_metadata = %{log: :debug}
      protected_metadata = %{log: false}

      assert route_signature(LegacyAllFeaturesRouter) == [
               {:get, "/.well-known/oauth-authorization-server", DiscoveryController, :show, "discovery",
                public_metadata, [:oauth_server]},
               {:options, "/.well-known/oauth-authorization-server", CORSController, :preflight, "cors",
                public_metadata, [:oauth_server]},
               {:get, "/.well-known/openid-configuration", OpenIDConfigurationController, :show,
                "open_id_configuration", public_metadata, [:oauth_server]},
               {:options, "/.well-known/openid-configuration", CORSController, :preflight, "cors", public_metadata,
                [:oauth_server]},
               {:get, "/.well-known/jwks.json", JWKSController, :show, "jwks", public_metadata, [:oauth_server]},
               {:options, "/.well-known/jwks.json", CORSController, :preflight, "cors", public_metadata,
                [:oauth_server]},
               {:get, "/.well-known/oauth-protected-resource", ProtectedResourceController, :show, "protected_resource",
                public_metadata, [:oauth_server]},
               {:options, "/.well-known/oauth-protected-resource", CORSController, :preflight, "cors", public_metadata,
                [:oauth_server]},
               {:get, "/oauth/authorize", AuthorizeController, :authorize, "authorize", protected_metadata,
                [:oauth_server]},
               {:post, "/oauth/authorize", AuthorizeController, :authorize, "authorize", protected_metadata,
                [:oauth_server]},
               {:post, "/oauth/token", TokenController, :create, "token", protected_metadata, [:oauth_server]},
               {:options, "/oauth/token", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]},
               {:post, "/oauth/par", PARController, :create, "par", protected_metadata, [:oauth_server]},
               {:options, "/oauth/par", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]},
               {:post, "/oauth/revoke", RevocationController, :create, "revocation", protected_metadata,
                [:oauth_server]},
               {:options, "/oauth/revoke", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]},
               {:post, "/oauth/introspect", IntrospectionController, :create, "introspection", protected_metadata,
                [:oauth_server]},
               {:options, "/oauth/introspect", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]},
               {:post, "/oauth/register", RegistrationController, :create, "registration", protected_metadata,
                [:oauth_server]},
               {:options, "/oauth/register", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]},
               {:get, "/oauth/register/:client_id", RegistrationController, :show, "registration", protected_metadata,
                [:oauth_server]},
               {:put, "/oauth/register/:client_id", RegistrationController, :update, "registration", protected_metadata,
                [:oauth_server]},
               {:delete, "/oauth/register/:client_id", RegistrationController, :delete, "registration",
                protected_metadata, [:oauth_server]},
               {:options, "/oauth/register/:client_id", CORSController, :preflight, "cors", protected_metadata,
                [:oauth_server]},
               {:post, "/oauth/device_authorization", DeviceAuthorizationController, :create, "device_authorization",
                protected_metadata, [:oauth_server]},
               {:options, "/oauth/device_authorization", CORSController, :preflight, "cors", protected_metadata,
                [:oauth_server]},
               {:get, "/oauth/device_verification", DeviceVerificationController, :verify, "device_verification",
                protected_metadata, [:oauth_server]},
               {:post, "/oauth/device_verification", DeviceVerificationController, :verify, "device_verification",
                protected_metadata, [:oauth_server]},
               {:post, "/oauth/bc-authorize", BackchannelAuthenticationController, :create,
                "backchannel_authentication", protected_metadata, [:oauth_server]},
               {:options, "/oauth/bc-authorize", CORSController, :preflight, "cors", protected_metadata,
                [:oauth_server]},
               {:get, "/oauth/end_session", EndSessionController, :end_session, "end_session", protected_metadata,
                [:oauth_server]},
               {:post, "/oauth/end_session", EndSessionController, :end_session, "end_session", protected_metadata,
                [:oauth_server]},
               {:get, "/oauth/check_session", CheckSessionController, :show, "check_session", protected_metadata,
                [:oauth_server]},
               {:get, "/oauth/userinfo", UserinfoController, :userinfo, "userinfo", protected_metadata,
                [:oauth_server]},
               {:post, "/oauth/userinfo", UserinfoController, :userinfo, "userinfo", protected_metadata,
                [:oauth_server]},
               {:options, "/oauth/userinfo", CORSController, :preflight, "cors", protected_metadata, [:oauth_server]}
             ]
    end

    test "route-class overrides replace only their class and preserve pipeline order" do
      metadata_routes = [
        {:get, "/.well-known/oauth-authorization-server"},
        {:options, "/.well-known/oauth-authorization-server"},
        {:get, "/.well-known/openid-configuration"},
        {:options, "/.well-known/openid-configuration"},
        {:get, "/.well-known/jwks.json"},
        {:options, "/.well-known/jwks.json"},
        {:get, "/.well-known/oauth-protected-resource"},
        {:options, "/.well-known/oauth-protected-resource"}
      ]

      interactive_routes = [
        {:get, "/oauth/authorize"},
        {:post, "/oauth/authorize"},
        {:get, "/oauth/device_verification"},
        {:post, "/oauth/device_verification"},
        {:get, "/oauth/end_session"},
        {:post, "/oauth/end_session"},
        {:get, "/oauth/check_session"}
      ]

      protocol_routes = [
        {:post, "/oauth/token"},
        {:options, "/oauth/token"},
        {:post, "/oauth/par"},
        {:options, "/oauth/par"},
        {:post, "/oauth/revoke"},
        {:options, "/oauth/revoke"},
        {:post, "/oauth/introspect"},
        {:options, "/oauth/introspect"},
        {:post, "/oauth/register"},
        {:options, "/oauth/register"},
        {:get, "/oauth/register/:client_id"},
        {:put, "/oauth/register/:client_id"},
        {:delete, "/oauth/register/:client_id"},
        {:options, "/oauth/register/:client_id"},
        {:post, "/oauth/device_authorization"},
        {:options, "/oauth/device_authorization"},
        {:post, "/oauth/bc-authorize"},
        {:options, "/oauth/bc-authorize"},
        {:get, "/oauth/userinfo"},
        {:post, "/oauth/userinfo"},
        {:options, "/oauth/userinfo"}
      ]

      for {method, path} <- metadata_routes do
        assert route_pipeline(ClassPipelineRouter, method, path) == [:oauth_metadata]
      end

      for {method, path} <- interactive_routes do
        assert route_pipeline(ClassPipelineRouter, method, path) == [
                 :oauth_interactive,
                 :oauth_common
               ]
      end

      for {method, path} <- protocol_routes do
        assert route_pipeline(ClassPipelineRouter, method, path) == [
                 :oauth_protocol,
                 :oauth_common
               ]
      end

      assert route_pipeline(
               EmptyMetadataPipelineRouter,
               :get,
               "/.well-known/oauth-authorization-server"
             ) == []

      assert route_pipeline(EmptyMetadataPipelineRouter, :post, "/oauth/token") == [
               :oauth_common
             ]
    end

    test "class expansion retains the complete legacy route order and catalog" do
      legacy = Enum.map(route_signature(LegacyAllFeaturesRouter), &Tuple.delete_at(&1, 6))
      classed = Enum.map(route_signature(ClassPipelineRouter), &Tuple.delete_at(&1, 6))

      assert classed == legacy
    end

    test "credential and presentation routes suppress Phoenix parameter logging in both expansion modes" do
      sensitive_routes = [
        {:post, "/oauth/credential"},
        {:get, "/oauth/credential_offer/:id"},
        {:post, "/oauth/deferred_credential"},
        {:get, "/oauth/presentation_request/:id"},
        {:post, "/oauth/presentation_response"},
        {:post, "/oauth/presentation_response/:id"},
        {:get, "/oauth/statuslist/:id"}
      ]

      for router <- [CredentialLoggingRouter, ClassedCredentialLoggingRouter],
          {method, path} <- sensitive_routes do
        route = find_route(router, method, path)
        assert route.metadata.log == false
      end

      for router <- [CredentialLoggingRouter, ClassedCredentialLoggingRouter],
          path <- [
            "/.well-known/openid-credential-issuer",
            "/.well-known/jwt-vc-issuer",
            "/.well-known/openid-federation"
          ] do
        route = find_route(router, :get, path)
        assert route.metadata.log == :debug
      end
    end

    test "prefix and protected-resource root options keep working with overrides" do
      refute find_route(
               PrefixedOverrideRouter,
               :get,
               "/.well-known/oauth-protected-resource"
             )

      assert find_route(
               PrefixedOverrideRouter,
               :get,
               "/.well-known/oauth-protected-resource/mcp/alpha"
             )

      assert find_route(PrefixedOverrideRouter, :get, "/.well-known/oauth-authorization-server")
      assert find_route(PrefixedOverrideRouter, :get, "/.well-known/openid-configuration")
      assert find_route(PrefixedOverrideRouter, :get, "/.well-known/jwks.json")
      assert find_route(PrefixedOverrideRouter, :get, "/mcp/oauth/authorize")
      assert find_route(PrefixedOverrideRouter, :post, "/mcp/oauth/token")

      assert route_pipeline(
               PrefixedOverrideRouter,
               :get,
               "/.well-known/oauth-protected-resource/mcp/alpha"
             ) == [:oauth_common]

      assert route_pipeline(PrefixedOverrideRouter, :get, "/mcp/oauth/authorize") == [
               :oauth_interactive,
               :oauth_common
             ]

      assert route_pipeline(PrefixedOverrideRouter, :post, "/mcp/oauth/token") == [
               :oauth_common
             ]
    end

    test "unknown and malformed class overrides fail during router compilation" do
      assert_raise ArgumentError, ~r/unknown route class.*browser/s, fn ->
        defmodule UnknownRoutePipelineClassRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [browser: :browser])
          end
        end
      end

      assert_raise ArgumentError, ~r/expected a keyword list/, fn ->
        defmodule NonKeywordRoutePipelinesRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [:metadata])
          end
        end
      end

      assert_raise ArgumentError, ~r/ordered list of pipeline atoms/, fn ->
        defmodule MalformedRoutePipelineValueRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [metadata: [:metadata, "not_an_atom"]])
          end
        end
      end

      assert_raise ArgumentError, ~r/ordered list of pipeline atoms.*nil/s, fn ->
        defmodule NilRoutePipelineValueRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [metadata: nil])
          end
        end
      end

      assert_raise ArgumentError, ~r/must use literal pipeline atoms/, fn ->
        defmodule AttributeRoutePipelineValueRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          @metadata_pipeline :metadata

          scope "/" do
            attesto_routes(route_pipelines: [metadata: @metadata_pipeline])
          end
        end
      end

      assert_raise ArgumentError, ~r/ordered list of pipeline atoms/, fn ->
        defmodule ImproperRoutePipelineListRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [interactive: [:interactive | :improper_tail]])
          end
        end
      end

      assert_raise ArgumentError, ~r/conflicting duplicate override/, fn ->
        defmodule DuplicateRoutePipelineClassRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(route_pipelines: [metadata: :one, metadata: :two])
          end
        end
      end

      assert_raise ArgumentError, ~r/conflicting option values/, fn ->
        defmodule DuplicateRoutePipelinesOptionRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(
              route_pipelines: [metadata: :one],
              route_pipelines: [metadata: :two]
            )
          end
        end
      end
    end

    test "endpoint opt-outs validate at macro expansion" do
      assert_raise ArgumentError, ~r/route-mount control :userinfo must expand at compile time to true or false/, fn ->
        defmodule MalformedUserInfoCapabilityRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(userinfo: :disabled)
          end
        end
      end

      assert_raise ArgumentError,
                   ~r/route-mount control :openid_configuration must expand at compile time to true or false/,
                   fn ->
                     defmodule MalformedOpenIDConfigurationCapabilityRouter do
                       use Phoenix.Router
                       use AttestoPhoenix.Router

                       scope "/" do
                         attesto_routes(openid_configuration: :disabled)
                       end
                     end
                   end

      assert_raise ArgumentError, ~r/route-mount control :userinfo has conflicting option values/, fn ->
        defmodule DuplicateUserInfoCapabilityRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(userinfo: false, userinfo: true)
          end
        end
      end

      assert_raise ArgumentError, ~r/route-mount control :openid_configuration has conflicting option values/, fn ->
        defmodule DuplicateOpenIDConfigurationCapabilityRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(openid_configuration: false, openid_configuration: true)
          end
        end
      end
    end

    test "all route-mount controls reject non-boolean compile-time values" do
      controls = [
        :registration,
        :registration_read,
        :registration_update,
        :device,
        :credential_issuance,
        :federation,
        :status_list,
        :presentation,
        :ciba,
        :logout,
        :session_management,
        :userinfo,
        :openid_configuration,
        :protected_resource_root
      ]

      for control <- controls do
        module = "MalformedRouteControl#{System.unique_integer([:positive])}"

        source = """
        defmodule #{module} do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(#{control}: :invalid)
          end
        end
        """

        assert_raise ArgumentError, ~r/route-mount control #{inspect(control)} must expand/, fn ->
          Code.compile_string(source)
        end
      end
    end

    test "rejects dynamic macro prefixes only when UserInfo suppression needs Provider Metadata" do
      assert_raise ArgumentError, ~r/cannot combine a dynamic :prefix/, fn ->
        defmodule DynamicUserInfoPrefixRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(prefix: "/:tenant", userinfo: false)
          end
        end
      end

      assert_raise ArgumentError, ~r/cannot combine a dynamic :prefix/, fn ->
        defmodule PartialDynamicUserInfoPrefixRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(prefix: "/org-:tenant", userinfo: false)
          end
        end
      end

      previous = Application.get_env(:attesto_phoenix, Config, :missing)
      Application.put_env(:attesto_phoenix, Config, openid_provider: false)

      on_exit(fn ->
        case previous do
          :missing -> Application.delete_env(:attesto_phoenix, Config)
          config -> Application.put_env(:attesto_phoenix, Config, config)
        end
      end)

      defmodule DynamicPrefixWithoutProviderMetadataRouter do
        use Phoenix.Router
        use AttestoPhoenix.Router

        scope "/" do
          attesto_routes(
            prefix: "/:tenant",
            userinfo: false,
            openid_configuration: false
          )
        end
      end

      assert find_route(DynamicPrefixWithoutProviderMetadataRouter, :post, "/:tenant/oauth/token")
      refute find_route(DynamicPrefixWithoutProviderMetadataRouter, :get, "/:tenant/oauth/userinfo")

      assert find_route(
               EscapedColonPrefixUserInfoDisabledRouter,
               :post,
               "/org\\:tenant/oauth/token"
             )
    end

    test "does not mount the end-session or check-session endpoints by default" do
      refute find_route(DefaultRouter, :get, "/oauth/end_session")
      refute find_route(DefaultRouter, :get, "/oauth/check_session")
    end

    test "mounts the end-session endpoint (GET + POST) with logout: true" do
      assert find_route(LogoutRouter, :get, "/oauth/end_session")
      assert find_route(LogoutRouter, :post, "/oauth/end_session")
    end

    test "mounts the check-session iframe with session_management: true" do
      route = find_route(LogoutRouter, :get, "/oauth/check_session")
      assert route
      assert route.plug == CheckSessionController
    end
  end

  describe "attesto_routes/1 protected-resource metadata (RFC 9728)" do
    test "mounts only the root document by default (RFC 9728 §3, backward compat)" do
      assert find_route(DefaultRouter, :get, "/.well-known/oauth-protected-resource")
      refute find_route(DefaultRouter, :get, "/.well-known/oauth-protected-resource/mcp")
    end

    test "protected_resource_paths mounts the §3.1 path-inserted URI (bare path normalized)" do
      route =
        find_route(ProtectedResourcePathRouter, :get, "/.well-known/oauth-protected-resource/mcp")

      assert route
      assert route.plug == ProtectedResourceController
      # The root document is still mounted alongside it.
      assert find_route(ProtectedResourcePathRouter, :get, "/.well-known/oauth-protected-resource")
    end

    # That the route stages the inserted path for the §3.3 controller guard is
    # proven end-to-end (through a router call, mismatch raising) in
    # ProtectedResourceControllerTest - Phoenix.Router.routes/1 does not expose
    # route privates for direct table introspection.

    test "protected_resource_root: false omits the root document" do
      refute find_route(
               ProtectedResourceRootlessRouter,
               :get,
               "/.well-known/oauth-protected-resource"
             )

      assert find_route(
               ProtectedResourceRootlessRouter,
               :get,
               "/.well-known/oauth-protected-resource/mcp"
             )
    end

    test "more than one path is a compile-time error pointing at the per-resource macro" do
      assert_raise ArgumentError, ~r/attesto_protected_resource_metadata/, fn ->
        defmodule TwoPathRouter do
          use Phoenix.Router
          use AttestoPhoenix.Router

          scope "/" do
            attesto_routes(protected_resource_paths: ["/mcp", "/files"])
          end
        end
      end
    end

    test "path normalization accepts bare and slashed forms, rejects degenerate paths" do
      normalize = &AttestoPhoenix.Router.normalize_protected_resource_paths!/1

      assert normalize.(["mcp"]) == ["/mcp"]
      assert normalize.(["/mcp"]) == ["/mcp"]
      assert normalize.([]) == []

      assert_raise ArgumentError, ~r/names no resource path/, fn -> normalize.([""]) end
      assert_raise ArgumentError, ~r/names no resource path/, fn -> normalize.(["/"]) end
      assert_raise ArgumentError, ~r/not a plain resource path/, fn -> normalize.(["a/../b"]) end
      assert_raise ArgumentError, ~r/not a plain resource path/, fn -> normalize.(["/mcp?x=1"]) end
      assert_raise ArgumentError, ~r/expected a resource path string/, fn -> normalize.([:mcp]) end
      assert_raise ArgumentError, ~r/expected a list/, fn -> normalize.("/mcp") end
    end
  end
end
