# AttestoPhoenix

[![Hex.pm](https://img.shields.io/hexpm/v/attesto_phoenix)](https://hex.pm/packages/attesto_phoenix)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto_phoenix)
[![Elixir CI](https://github.com/XukuLLC/attesto_phoenix/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto_phoenix/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto_phoenix/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)
[![OpenID Certified](https://img.shields.io/badge/OpenID-Certified-F78C40)](https://openid.net/certification/certified-openid-connect-implementations/)

An OAuth 2.0 and OpenID Connect authorization server for Phoenix and Ecto,
built on [attesto](https://hex.pm/packages/attesto). It mounts the protocol
endpoints into your router, stores OAuth state in PostgreSQL through your
repo, and provides plugs that protect your own API routes with the tokens it
issues.

## What it provides

- **HTTP endpoints**, mounted with one router macro: authorization, token,
  pushed authorization requests (RFC 9126), revocation (RFC 7009),
  introspection (RFC 7662), discovery (RFC 8414 and OpenID Connect Discovery),
  JWKS, UserInfo, and protected-resource metadata (RFC 9728). Dynamic client
  registration (RFC 7591/7592), CIBA, the device grant (RFC 8628), logout and
  session management, and the OpenID4VCI and OpenID4VP credential endpoints
  are opt-in.
- **Protected-resource plugs** that verify access-token JWTs locally
  (signature, issuer, audience, scope) and enforce DPoP (RFC 9449) and mTLS
  (RFC 8705) sender constraint, with no token database or introspection call
  per request.
- **Ecto-backed stores** for every piece of mutable OAuth state: authorization
  codes, refresh tokens, DPoP nonces and replay records, PAR references, device
  codes, CIBA requests, logout sessions and consent grants. A load-balanced
  deployment keeps no OAuth state per node.
- **Mix tasks**: an idempotent installer, a migration generator, and a local
  HTTPS certificate generator for development.

Typical uses are an authorization server for first-party apps and machine
clients; an API that AI assistants connect to over the Model Context Protocol,
whose authorization specification uses PKCE, protected-resource metadata, and
client registration or Client ID Metadata Documents; a resource server whose
tokens are useless when stolen without the DPoP key or client certificate; and
an OpenID4VCI issuer or OpenID4VP verifier for SD-JWT VC and ISO mdoc
credentials.

## What the host supplies

The package does not own your client registry, principal store, secret
hashing, scope catalog, resource-owner authentication, consent screens,
signing keys, or audit log. The host supplies each through a behaviour module
or callback in `AttestoPhoenix.Config`:

| Concern | Config key | Behaviour |
| --- | --- | --- |
| Client registry | `:client_store` | `AttestoPhoenix.ClientStore` |
| Principals | `:principal_store` | `AttestoPhoenix.PrincipalStore` |
| Scope policy | `:scope_policy` | `AttestoPhoenix.ScopePolicy` |
| Login and consent | `:consent_policy` | `AttestoPhoenix.ConsentPolicy` |
| ID token and UserInfo claims | `:claims_provider` | `AttestoPhoenix.ClaimsProvider` |
| Audit events | `:event_sink` | `AttestoPhoenix.EventSink` |
| Signing keys | `:keystore` | `Attesto.Keystore` |

## Where it sits in the Attesto family

| Concern | `attesto` (core) | `attesto_phoenix` (this package) |
| --- | --- | --- |
| JWT mint/verify, JWKS, DPoP, mTLS, PKCE, scopes | yes | reuses core |
| `private_key_jwt`, signed request objects, JARM, token exchange primitives | yes | wires into endpoints |
| Grant orchestration primitives | yes | reuses core |
| HTTP endpoints + router macro | no | yes |
| Protected-resource plugs | core plug building blocks | Phoenix-friendly wrappers |
| Ecto-backed token stores | store *behaviours* only | Ecto *implementations* |
| Client registry, principals, keys, audit | no | supplied via callbacks |

- [`attesto`](https://hex.pm/packages/attesto) is the transport-neutral OAuth,
  OIDC, FAPI, DPoP, and mTLS engine. Depend on it directly to build your own
  transport. Its README lists the
  [specifications covered](https://github.com/XukuLLC/attesto#rfc-coverage).
- [`attesto_client`](https://hex.pm/packages/attesto_client) provides OAuth,
  OIDC, and FAPI client flows and verification.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) is an
  authenticated MCP server that reuses this package's issuer, verification,
  revocation, principal, DPoP, and mTLS policy.
- [`attesto_mcp`](https://hex.pm/packages/attesto_mcp) is the lower-level
  authorization boundary for applications with a custom MCP transport.

## Certification

<a href="https://openid.net/certification/certified-openid-connect-implementations/"><img src="https://openid.net/wordpress-content/uploads/2016/04/oid-l-certification-mark-l-rgb-150dpi-90mm.png" alt="OpenID Certified" width="180" align="right"></a>

An authorization server built from `attesto` and `attesto_phoenix` is
[OpenID Certified](https://openid.net/certification/certified-openid-connect-implementations/)
for these profiles:

| Profile | Certified versions | Date |
| --- | --- | --- |
| [FAPI 2.0 Security Profile Final and Message Signing Final, OP](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/) | AttestoPhoenix 4.2.0 / Attesto 2.6.1 | 2026-10-18 |
| FAPI 2.0 Security Profile Final and Message Signing Final, OP | Attesto 1.0 | 2026-07-06 |
| [FAPI-CIBA, OP](https://openid.net/certification/certified-fapi-ciba-openid-providers-profiles/) | Attesto 1.0 | 2026-07-08 |
| [OpenID Connect Basic, OP](https://openid.net/certification/certified-openid-providers-profiles/) | Attesto 1.0.0 | 2026-07-04 |
| OpenID Connect Config, OP | Attesto 1.0 | 2026-07-08 |
| [RP-Initiated Logout and Back-Channel Logout, OP](https://openid.net/certification/certified-openid-providers-for-logout-profiles/) | Attesto 1.0.0 | 2026-07-04 |
| Front-Channel Logout, OP | Attesto 1.0 | 2026-07-07 |
| Session Management, OP | Attesto 1.0 | 2026-07-07 |
| [OpenID4VCI 1.0 + HAIP 1.0 issuer](https://openid.net/certification/certified-oid4vci-haip-final/) | Attesto 2.2.2 / AttestoPhoenix 3.5.1 / attesto_client 2.6.1 | 2026-10-06 |
| [OpenID4VP 1.0 + HAIP 1.0 verifier](https://openid.net/certification/certified-oid4vp-haip-final/) | Attesto 2.2.2 / AttestoPhoenix 3.5.1 / attesto_client 2.6.1 | 2026-10-06 |

It is the first Elixir provider with FAPI 2.0 certification. The credential
certification covers SD-JWT VC and ISO mdoc; see
[Verifiable credentials](guides/verifiable_credentials.md#certified-configuration).

## Installation

Add `attesto_phoenix` to your dependencies. The installer uses
[Igniter](https://hex.pm/packages/igniter), which is needed only while you run
it and is not a runtime dependency of this package:

```elixir
def deps do
  [
    {:attesto_phoenix, "~> 6.0"},
    {:igniter, "~> 0.6", only: [:dev], runtime: false}
  ]
end
```

Requires Elixir `~> 1.18`, `attesto >= 2.44.0 and < 3.0.0`, Phoenix
`~> 1.7.26` or `>= 1.8.19`, and PostgreSQL for the bundled stores. `req` is an optional dependency
used by the Client ID Metadata Document fetcher, CIBA ping delivery, and
Back-Channel Logout delivery.

Upgrading an existing installation: see [Upgrading](guides/upgrading.md).

## Quick start

The installer is idempotent. It writes the configuration, the router mount,
the sweeper child, and stubs for the host-owned callback modules; it does not
guess your client registry, principal model, or authorization policy.

```bash
mix deps.get
mix attesto_phoenix.install
mix attesto_phoenix.gen.migration --repo MyApp.Repo
mix ecto.migrate
```

Pass `--oauth-path-prefix /mcp/oauth` to mount the endpoints somewhere other
than `/oauth`, and `--schema-prefix oauth` (to both tasks) for a non-default
PostgreSQL schema. See [Routes and endpoints](guides/routes.md#path-prefix) and
[Database, sweeper and clustering](guides/database.md#schema-prefix).

Then finish the pieces the installer cannot write for you:

1. Fill in the generated callback modules and configure a keystore that
   implements `Attesto.Keystore`.
2. Use an `https` issuer. The issuer must be an `https` URL (RFC 8414 §2)
   and there is no switch to disable that. In development,
   `mix attesto_phoenix.gen.dev_https` generates a locally trusted certificate;
   see [Local HTTPS for development](guides/local_https.md).
3. Set `ATTESTO_REFRESH_SUCCESSOR_SECRET`, one stable value of at least
   **32 bytes**, identical on every node, before the first non-development
   boot. Config validation rejects the bundled Ecto refresh store with its
   default retry grace when the secret is absent or too short. See [Refresh tokens](guides/refresh_tokens.md).
4. Install the request-body reader on the endpoint's `Plug.Parsers`.
   Without it, every protocol `POST` with a form or JSON body is refused with
   a 400.

The rest of this section shows the same wiring explicitly, to review what the
installer generated or to wire a host by hand.

### Configuration

```elixir
# config/config.exs
config :attesto_phoenix,
  otp_app: :my_app,
  repo: MyApp.Repo

config :my_app, AttestoPhoenix.Config,
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  keystore: MyApp.Keystore,
  repo: MyApp.Repo,
  principal_kinds: {MyApp.OAuth.PrincipalStore, :principal_kinds},

  # host policy modules
  client_store: MyApp.OAuth.ClientStore,
  principal_store: MyApp.OAuth.PrincipalStore,
  scope_policy: MyApp.OAuth.ScopePolicy,
  consent_policy: MyApp.OAuth.ConsentPolicy,
  claims_provider: MyApp.OIDC.ClaimsProvider,
  event_sink: MyApp.OAuth.Events,

  # Ecto stores, shared by every node
  code_store: AttestoPhoenix.Store.EctoCodeStore,
  refresh_store: AttestoPhoenix.Store.EctoRefreshStore,
  nonce_store: AttestoPhoenix.Store.EctoNonceStore,
  replay_check: {AttestoPhoenix.Store.EctoReplayCheck, :check_and_record},
  par_store: AttestoPhoenix.Store.EctoPARStore,
  sweep_interval_ms: 60_000
```

```elixir
# config/runtime.exs
config :attesto_phoenix,
  refresh_successor_secret: System.fetch_env!("ATTESTO_REFRESH_SUCCESSOR_SECRET")
```

```elixir
# lib/my_app/application.ex
children = [
  MyApp.Repo,
  {AttestoPhoenix.Store.Sweeper, config: AttestoPhoenix.Config.from_otp_app(:my_app)}
]
```

Required keys are validated when the config is built, so a misconfiguration
fails at boot. [Configuration](guides/configuration.md) covers the remaining
keys and the host callbacks; [Example configurations](guides/examples.md) has
complete setups for a confidential client, a public PKCE client, and a native
app.

### Routes

```elixir
# lib/my_app_web/endpoint.ex
plug Plug.Parsers,
  parsers: [:urlencoded, :multipart, :json],
  pass: ["*/*"],
  json_decoder: Phoenix.json_library(),
  body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
```

```elixir
# lib/my_app_web/router.ex
defmodule MyAppWeb.Router do
  use MyAppWeb, :router
  use AttestoPhoenix.Router

  pipeline :attesto_phoenix_config do
    plug AttestoPhoenix.Plug.PutConfig, otp_app: :my_app
  end

  scope "/" do
    attesto_routes(pipeline: :attesto_phoenix_config)
  end
end
```

This mounts discovery and JWKS under `/.well-known/` and the authorization,
token, PAR, revocation, introspection and UserInfo endpoints under `/oauth/`.
[Routes and endpoints](guides/routes.md) has the full route table and the
mount options.

### Protecting your API

```elixir
pipeline :api_protected do
  plug AttestoPhoenix.Plug.Authenticate
end

pipeline :reports_read do
  plug AttestoPhoenix.Plug.RequireScopes, "read:reports"
end

scope "/api", MyAppWeb do
  pipe_through [:api, :api_protected]

  scope "/reports" do
    pipe_through :reports_read
    get "/", ReportController, :index
  end
end
```

`AttestoPhoenix.Plug.Authenticate` verifies the access token, enforces DPoP and
mTLS binding when enabled, resolves the subject through `:load_principal`, and
assigns `conn.assigns.attesto_claims`, `attesto_principal` and
`attesto_context`. Access tokens are self-contained and stay valid until `exp`;
`POST /oauth/revoke` revokes refresh tokens, not access tokens already issued.
See [Protecting resources](guides/protecting_resources.md).

## Guides

### Setup

- [Configuration](guides/configuration.md): the shape of
  `AttestoPhoenix.Config`, how a request resolves its config, host policy
  modules, login and consent callbacks, scope and subject policy.
- [Example configurations](guides/examples.md): confidential client, public
  PKCE client, native app.
- [Routes and endpoints](guides/routes.md): `attesto_routes/1` options, the
  body reader, path prefixes, per-class pipelines, OAuth-only servers, the
  route table.
- [Local HTTPS for development](guides/local_https.md): a locally trusted
  mkcert certificate for `https://localhost`.
- [Migrating from an existing OAuth provider](guides/consumer_migration.md):
  replacing another provider while keeping historical migrations runnable.
- [Livebook demo](notebooks/attesto_phoenix_demo.livemd): a self-contained
  resource-server demo using `Req` and `req_dpop`.

### Authorization server

- [Client authentication and sender-constrained tokens](guides/client_authentication.md):
  authentication methods, mTLS behind a TLS terminator, client assertion
  audience, requiring DPoP, introspection authorization, signed request
  objects and JARM, FAPI 2.0.
- [Refresh tokens](guides/refresh_tokens.md): rotation grace and its encryption
  key, inactivity and fixed family lifetime, binding, and a live principal
  check on every refresh.
- [Authorization-code hooks](guides/authorization_code.md): a signed
  grant-identity claim, a transactional completion callback, and host-private
  state carried with the code.
- [Resource indicators](guides/resource_indicators.md): per-resource `aud`
  (RFC 8707) when one server fronts several APIs or MCP endpoints.
- [Native apps and Client ID Metadata Documents](guides/native_apps.md): the
  RFC 8252 profile and clients identified by a metadata URL.
- [Dynamic client registration](guides/dynamic_registration.md): admission
  control, registrable grant types, and how to treat registered metadata.

### Optional flows

Each is off until its route flag and config are set.

- [CIBA and device authorization](guides/ciba_and_device.md): approval on a
  second device (OpenID Connect CIBA, RFC 8628).
- [Logout and session management](guides/logout.md): RP-Initiated,
  Back-Channel and Front-Channel Logout, and Session Management.
- [Verifiable credentials](guides/verifiable_credentials.md): OpenID4VCI
  issuer, OpenID4VP verifier including Digital Credentials API presentations,
  Token Status List, OpenID Federation entity configuration.
- [Identity Assertion grant](guides/identity_assertion_grant.md): the
  `jwt-bearer` grant for ID-JAG and MCP enterprise-managed authorization.
- [Post-quantum deployment](guides/post_quantum.md): opt-in RFC 9964 ML-DSA
  access tokens and the rollout sequence.

### Protected resources

- [Protecting resources](guides/protecting_resources.md): the plugs,
  protected-resource metadata, cookie credentials, the DPoP target URI.
- [Error envelope hooks](guides/error_envelope.md): keeping a host's JSON error
  format with `:send_error`, `:www_authenticate` and `:no_store`.

### Operations

- [Database, sweeper and clustering](guides/database.md): the generated
  migration, schema prefix, the sweeper process, multi-node requirements,
  custom stores.
- [Proxy and canonical host](guides/proxy_canonical_host.md): issuer,
  forwarded headers and HTTPS behind a proxy or CDN.
- [Replay and nonce stores in production](guides/replay_nonce_production.md):
  shared-store requirements for DPoP replay and nonce handling.
- [Telemetry, events and error logs](guides/observability.md): endpoint
  telemetry spans, host events, and the fixed `Logger.error` messages.

### Upgrading

- [Upgrading](guides/upgrading.md): migration milestones in order and the
  changes each release needs, with links to the version-specific guides.
- [CHANGELOG](CHANGELOG.md): release history.

## Development

```bash
mix deps.get
mix precommit
mix test --include ecto   # requires Postgres
```

See [CONTRIBUTING](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).
