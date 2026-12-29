defmodule AttestoPhoenix.MixProject do
  @moduledoc false
  use Mix.Project

  alias AttestoPhoenix.Controller.DiscoveryController
  alias AttestoPhoenix.Controller.JWKSController
  alias AttestoPhoenix.Controller.PARController
  alias AttestoPhoenix.Controller.RegistrationController
  alias AttestoPhoenix.Controller.RevocationController
  alias AttestoPhoenix.Controller.TokenController
  alias AttestoPhoenix.Controller.UserinfoController
  alias AttestoPhoenix.OpenAPI.TokenEndpoint
  alias AttestoPhoenix.Plug.PutConfig
  alias AttestoPhoenix.Schema.Authorization
  alias AttestoPhoenix.Schema.DPoPNonce
  alias AttestoPhoenix.Schema.DPoPReplay
  alias AttestoPhoenix.Schema.RefreshToken
  alias AttestoPhoenix.Store.EctoCodeStore
  alias AttestoPhoenix.Store.EctoNonceStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias AttestoPhoenix.Store.EctoReplayCheck
  alias AttestoPhoenix.Store.PAR.ETS
  alias AttestoPhoenix.Store.Sweeper

  @version "6.3.0"
  @url "https://github.com/XukuLLC/attesto_phoenix"
  @maintainers ["Neil Berkman"]
  @attesto_requirement ">= 2.44.0 and < 3.0.0"
  @hex_package_tasks ["hex.build", "hex.publish"]

  def project do
    [
      name: "AttestoPhoenix",
      app: :attesto_phoenix,
      version: @version,
      elixir: "~> 1.18",
      package: package(),
      source_url: @url,
      homepage_url: @url,
      maintainers: @maintainers,
      description:
        "Phoenix/Ecto OAuth 2.0 / OIDC authorization server layer over attesto: " <>
          "authorization, token, PAR, revocation, discovery, JWKS, UserInfo, " <>
          "protected-resource plugs, and Ecto-backed token stores.",
      deps: deps(),
      elixirc_paths: elixirc_paths(Mix.env()),
      docs: docs(),
      aliases: aliases(),
      dialyzer: [
        ignore_warnings: ".dialyzer_ignore.exs",
        plt_add_apps: [:mix, :ex_unit],
        plt_core_path: "priv/plts",
        plt_file: {:no_warn, "priv/plts/attesto_phoenix.plt"}
      ]
    ]
  end

  def cli do
    [preferred_envs: [precommit: :test]]
  end

  def application do
    [extra_applications: [:logger], mod: {AttestoPhoenix.Application, []}]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  # Co-develop against an Attesto source checkout only when explicitly opted in.
  # `ATTESTO_SOURCE_PATH` is the CI-friendly form; ATTESTO_PATH=1 retains the
  # local sibling-checkout shorthand. Both are validated before becoming path
  # dependencies, so a typo cannot silently exercise a released core instead.
  #
  # `mix hex.build` / `mix hex.publish` run in :dev, and a path dep cannot be
  # packaged ("only Hex packages can be dependencies"). Keep those tasks on the
  # Hex requirement even when a developer's shell exports a path opt-in. This
  # also makes the generated package metadata the release contract every time.
  #
  # Attesto 2.37.0 additionally supplies the DPoP-only protected-resource
  # policy used by this package.
  defp attesto_dep do
    source_path = System.get_env("ATTESTO_SOURCE_PATH")

    cond do
      hex_package_task?() -> {:attesto, @attesto_requirement}
      is_binary(source_path) and source_path != "" -> attesto_source_dep!(source_path)
      System.get_env("ATTESTO_PATH") in ~w(1 true) -> attesto_source_dep!("../attesto")
      true -> {:attesto, @attesto_requirement}
    end
  end

  defp hex_package_task? do
    Enum.any?(System.argv(), &(&1 in @hex_package_tasks))
  end

  defp attesto_source_dep!(path) do
    expanded_path = Path.expand(path)

    if File.dir?(expanded_path) and
         File.regular?(Path.join(expanded_path, "mix.exs")) and
         (File.dir?(Path.join(expanded_path, ".git")) or
            File.regular?(Path.join(expanded_path, ".git"))) do
      {:attesto, path: expanded_path}
    else
      Mix.raise(
        "Attesto source dependency path #{inspect(path)} must point to a Git checkout " <>
          "containing mix.exs (resolved to #{inspect(expanded_path)})"
      )
    end
  end

  defp deps do
    [
      # Core OAuth2/OIDC primitives: Token, IDToken, DPoP, MTLS, Scope,
      # AuthorizationCode, AuthorizationRequest, RefreshToken, Discovery,
      # OpenIDDiscovery, the store behaviours, and the base plugs.
      attesto_dep(),
      # Canonical DNS policy and resolution names (IDNA 2008 / UTS #46).
      {:idna, "~> 8.0"},
      # ISO 18013-5 mdoc encoding for the mso_mdoc credential issuance path.
      {:cbor, "~> 1.0", optional: true},
      # Ecto-backed CodeStore/RefreshStore/NonceStore/ReplayCheck + the migration
      # generator.
      {:ecto_sql, "~> 3.10"},
      # Security floor for Ecto, which ecto_sql brings in. Ecto 3.4.0 through
      # 3.14.2 grow the query cache without bound from interpolated JSON paths
      # and splice lists (CVE-2026-118391).
      {:ecto, ">= 3.14.3 and < 4.0.0"},
      # Security floor for Ecto SQL's connection layer. Earlier releases can
      # execute the :log MFA in a forged, enumerated DBConnection stream struct
      # (CVE-2026-133555).
      {:db_connection, ">= 2.10.3 and < 3.0.0"},
      # Security floor for Ecto's Decimal dependency. Decimal < 3.1.2 permits
      # unbounded allocation through attacker-controlled `round/3` places
      # (CVE-2026-97853).
      {:decimal, ">= 3.1.2 and < 4.0.0"},
      # Runtime events emitted by the sweeper-liveness monitor.
      {:telemetry, "~> 1.0"},
      # Controllers + the attesto_routes/1 router macro.
      {:phoenix, "~> 1.7.26 or >= 1.8.19 and < 2.0.0"},
      # Optional OpenAPI structs for hosts that publish an OpenApiSpex spec.
      {:open_api_spex, "~> 3.0", optional: true},
      # Plug behaviours for the protected-resource plugs (also a Phoenix
      # transitive dependency).
      {:plug, ">= 1.21.0 and < 2.0.0"},
      # Called directly for the interaction view token and the refresh
      # successor ciphertext, and otherwise resolved only through plug and
      # phoenix, whose requirements admit 2.2.0. Releases before 2.2.1 raise
      # on a non-binary token with the derived key among the arguments in the
      # stack trace (CVE-2026-105963).
      {:plug_crypto, ">= 2.2.1 and < 3.0.0"},
      # `mix attesto_phoenix.install` (Mix.Tasks.AttestoPhoenix.Install) is an
      # upgrade-aware Igniter installer: it inspects the host's config and router
      # and applies idempotent patches. Declared `optional: true` so the runtime
      # hex package never forces igniter onto a consumer that only depends on the
      # library at runtime. The dependency is present for the install task to
      # compile against and for a host that opts into running the installer, but
      # it is not a transitive runtime requirement. Igniter 0.6 is the oldest
      # line that compiles on this package's supported Elixir/OTP floor.
      {:igniter, ">= 0.6.0 and < 0.8.1 or >= 0.8.4 and < 1.0.0", optional: true},
      {:mint, ">= 1.12.2 and < 2.0.0", optional: true},

      # HTTP client for the bundled Client ID Metadata/JWT JWKS fetcher, CIBA
      # ping deliverer, and Back-Channel Logout client. Req -> Finch -> Mint
      # gives redirect control, connect/receive timeouts, and the connect-by-IP
      # pinning the SSRF guard needs (Mint's `:hostname` connect option keeps TLS
      # SNI + certificate verification on the original host while the socket
      # targets a validated IP). Declared `optional: true` so a host that never
      # enables those outbound paths - or supplies its own adapters - pays
      # nothing for it.
      {:req, ">= 0.6.1 and < 1.0.0", optional: true},

      # test - the bundled Ecto stores run against a real Postgres repo.
      {:postgrex, ">= 0.23.1", only: [:dev, :test]},
      # test-only client interop: prove the protected-resource plug accepts
      # DPoP requests generated by an external Req client package.
      {:req_dpop, "~> 0.11.0", only: :test, runtime: false},
      # test-only HTTP origin server for outbound delivery/fetch tests. Bandit
      # avoids pulling the advisory-affected Cowboy/Cowlib stack into the lock.
      # No patched Hex release exists yet for CVE-2026-105659, so pin the
      # upstream fix exactly until the next Bandit release is published.
      {:bandit,
       git: "https://github.com/mtrudel/bandit.git",
       ref: "d88b21953c65061f21136ea76a89a4f95a2ac7a1",
       only: :test,
       override: true},

      # dev / quality
      {:ex_doc, "~> 0.40", only: :dev, runtime: false},
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4", only: [:dev], runtime: false},
      {:quokka, "~> 2.12", only: [:dev, :test], runtime: false}
    ]
  end

  defp aliases do
    [
      setup: ["deps.get"],
      precommit: [
        "format --check-formatted",
        "compile --warnings-as-errors",
        "credo --strict",
        "test"
      ]
    ]
  end

  defp docs do
    [
      main: "readme",
      source_ref: "v#{@version}",
      source_url: @url,
      # Hidden functions that the changelog and one moduledoc name; render
      # them as code without links.
      skip_code_autolink_to: [
        "AttestoPhoenix.Callback.to_fun1/1",
        "AttestoPhoenix.Config.schema_prefix/0,1",
        "AttestoPhoenix.Schema.DeviceCode.to_pending_view/1",
        "c:Attesto.CodeStore.get/1",
        "AttestoPhoenix.Store.EctoCodeStore.get/1",
        "AttestoPhoenix.Store.EctoCodeStore.take/1",
        "AttestoPhoenix.Store.EctoCodeStore.delete_unconsumed/1",
        "Attesto.Plug.Authenticate.init/1",
        "Attesto.URI.valid_port?/2",
        "AttestoPhoenix.Plug.Authenticate.init/1",
        "AttestoPhoenix.RedirectURIRegistration.valid?/2"
      ],
      extras: [
        "README.md",
        # Setup
        "guides/configuration.md",
        "guides/examples.md",
        "guides/routes.md",
        "guides/local_https.md",
        "guides/consumer_migration.md",
        # Authorization server
        "guides/client_authentication.md",
        "guides/refresh_tokens.md",
        "guides/authorization_code.md",
        "guides/resource_indicators.md",
        "guides/native_apps.md",
        "guides/dynamic_registration.md",
        # Optional flows
        "guides/ciba_and_device.md",
        "guides/logout.md",
        "guides/verifiable_credentials.md",
        "guides/identity_assertion_grant.md",
        "guides/post_quantum.md",
        # Protected resources
        "guides/protecting_resources.md",
        "guides/error_envelope.md",
        # Operations
        "guides/database.md",
        "guides/proxy_canonical_host.md",
        "guides/replay_nonce_production.md",
        "guides/observability.md",
        # Upgrading
        "guides/upgrading.md",
        "guides/upgrade_6_0.md",
        "guides/upgrade_5_0.md",
        "guides/upgrade_4_0.md",
        "guides/upgrade_3_5.md",
        "guides/upgrade_3_4_1_security.md",
        "guides/upgrade_3_0_schema_prefix.md",
        "notebooks/attesto_phoenix_demo.livemd",
        "CHANGELOG.md",
        "CONTRIBUTING.md",
        "LICENSE"
      ],
      groups_for_extras: [
        Setup: ~r/guides\/(configuration|examples|routes|local_https|consumer_migration)\.md/,
        "Authorization server":
          ~r/guides\/(client_authentication|refresh_tokens|authorization_code|resource_indicators|native_apps|dynamic_registration)\.md/,
        "Optional flows":
          ~r/guides\/(ciba_and_device|logout|verifiable_credentials|identity_assertion_grant|post_quantum)\.md/,
        "Protected resources": ~r/guides\/(protecting_resources|error_envelope)\.md/,
        Operations: ~r/guides\/(database|proxy_canonical_host|replay_nonce_production|observability)\.md/,
        Upgrading: ~r/guides\/(upgrading|upgrade_.*)\.md/,
        Notebooks: ~r/notebooks\/.*/,
        Changelog: ~r/CHANGELOG\.md/,
        Contributing: ~r/CONTRIBUTING\.md/,
        License: ~r/LICENSE/
      ],
      groups_for_modules: [
        Setup: [
          AttestoPhoenix,
          AttestoPhoenix.Config,
          PutConfig,
          AttestoPhoenix.Router
        ],
        "Host contracts (behaviours)": [
          AttestoPhoenix.ClientStore,
          AttestoPhoenix.PrincipalStore,
          AttestoPhoenix.ScopePolicy,
          AttestoPhoenix.ConsentPolicy,
          AttestoPhoenix.RegistrationStore,
          AttestoPhoenix.EventSink
        ],
        Controllers: [
          TokenController,
          RevocationController,
          DiscoveryController,
          JWKSController,
          PARController,
          RegistrationController,
          UserinfoController
        ],
        OpenAPI: [
          TokenEndpoint
        ],
        Stores: [
          EctoCodeStore,
          EctoRefreshStore,
          EctoReplayCheck,
          EctoNonceStore,
          ETS,
          Sweeper
        ],
        Schemas: [
          Authorization,
          RefreshToken,
          DPoPReplay,
          DPoPNonce
        ],
        Shared: [
          AttestoPhoenix.AuthorizationCodePrivateContext,
          AttestoPhoenix.OAuthError,
          AttestoPhoenix.Event,
          AttestoPhoenix.Telemetry,
          AttestoPhoenix.PARStore,
          AttestoPhoenix.ResourceAudiencePolicy,
          AttestoPhoenix.RequestContext
        ]
      ]
    ]
  end

  defp package do
    [
      maintainers: @maintainers,
      licenses: ["MIT"],
      links: %{
        "Changelog" => "https://hexdocs.pm/attesto_phoenix/changelog.html",
        "GitHub" => @url
      },
      files: ~w(lib guides notebooks LICENSE mix.exs README.md CHANGELOG.md CONTRIBUTING.md)
    ]
  end
end
