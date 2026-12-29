# Routes and endpoints

`AttestoPhoenix.Router` provides `attesto_routes/1`, which mounts the
authorization-server endpoints into a Phoenix router. This guide covers the
mount, the request-body reader the endpoints depend on, path prefixes,
pipelines, the OIDC route controls, and the full route table.

## Mounting

```elixir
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

The installer writes this pipeline and repairs route output from older
installer releases that mounted `attesto_routes/1` without it. Add any shared
transport-only plugs to the same pipeline; use `:route_pipelines` for browser
session or content-negotiation differences.

## The request-body reader

OAuth request and response parameters are single-valued unless their defining
extension explicitly permits repetition. Attesto controllers inspect the raw
query string and reject repeated scalar names before dispatch. Phoenix's normal
URL-encoded and JSON parsers convert a request body to a map earlier in the
endpoint and lose that evidence, so configure the endpoint's existing
`Plug.Parsers` entry to use Attesto's body reader:

```elixir
plug Plug.Parsers,
  parsers: [:urlencoded, :multipart, :json],
  pass: ["*/*"],
  json_decoder: Phoenix.json_library(),
  body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
```

This option belongs on the endpoint's `Plug.Parsers`, before the router. Adding
a router-pipeline plug after parsing cannot recover repeated form names. The
reader inspects the original bytes without retaining the body. It keeps only
decoded form names and allowed `resource` values until controller dispatch.
Repeated RFC 8707 `resource` form values are preserved as a list so every
requested audience is validated; other repeated top-level query or URL-encoded
form names, and repeated JSON object names at any level, receive a generic HTTP
400 response. See
`AttestoPhoenix.DuplicateParameterGuard` when composing it with an existing
custom body reader.

A protocol `POST`, `PUT` or `PATCH` with a form or JSON body is refused with a
400 unless `AttestoPhoenix.DuplicateParameterGuard.read_body/2` read it, and a
`multipart` body on a protocol endpoint is always refused. A test that passes a
map of parameters to `Phoenix.ConnTest.post/3` never reaches the reader and is
refused as well. Send the encoded body:

```elixir
conn
|> put_req_header("content-type", "application/x-www-form-urlencoded")
|> post(~p"/oauth/token", URI.encode_query(params))
```

The POST token, introspection, revocation, and PAR endpoints reject every
non-empty query string. Put all protocol parameters in the request body and do
not append tracing, tenant, or routing parameters to those endpoint URLs. A
`POST` to the authorization endpoint with any query string is refused as
well; its parameters go in the body.

## Path prefix

The macro's `:prefix` is the path before its fixed `/oauth/*` tails. For the
usual `/mcp/oauth/*` mount, use `attesto_routes(prefix: "/mcp", ...)` and set
`oauth_path_prefix: "/mcp/oauth"`. Per-endpoint path overrides are supported
for hosts that manually mount the corresponding route; they do not add or move
routes in the bundled macro, so a custom advertised path must have a matching
host route.

The installer's `--oauth-path-prefix` option accepts `/oauth` or a prefix
ending in `/oauth` only, with slash-separated literal segments containing only
letters, digits, `_`, or `-`. `/mcp/oauth` generates
`attesto_routes(prefix: "/mcp")`; an arbitrary suffix such as `/auth` is
rejected before any files change. A deployment that needs a different suffix
or a per-endpoint path override mounts the matching routes manually and
configures the advertised paths together.

With `:oauth_path_prefix` set, the discovery documents and the RFC 7591
`registration_client_uri` advertise the prefixed paths, and
`AttestoPhoenix.Config.to_attesto_config/2` passes the resolved token path into
the core config. Explicit per-endpoint overrides such as `:token_path` take
precedence over the prefix.

## Pipelines per route class

When interactive routes need host session/resource-owner support that protocol
clients must not inherit, classify the generated routes without hand-writing
the route catalog:

```elixir
attesto_routes(
  pipeline: :oauth_common,
  route_pipelines: [
    interactive: [:oauth_interactive, :oauth_common]
  ],
  registration: true
)
```

`:metadata` covers discovery, OpenID configuration, JWKS, and protected-resource
metadata; `:interactive` covers authorization, device verification, end-session,
and check-session; `:protocol` covers the remaining OAuth/OIDC endpoints. Each
override is the complete ordered list for that class, while omitted classes use
`pipeline:`. The host owns the actual session, resource-owner authentication,
CSRF, and content-negotiation policy. In particular, do not place externally
submitted OAuth POST endpoints behind generic browser CSRF or browser-only
`Accept` handling. Write pipeline names as literal atoms/lists inside the
Phoenix `scope`; module attributes are not available when Phoenix expands the
nested route macro.

## OAuth-only servers and the OIDC routes

The OIDC-only local route mounts default on for route compatibility. Runtime
config also defaults `openid_provider` to `true`, preserving existing OIDC
hosts. An OAuth authorization server that does not act as an OpenID Provider
sets `openid_provider: false` and can retain
authorization, token, PAR, revocation, introspection, JWKS, and RFC 8414
metadata without OIDC advertising. It may also omit both unused routes:

```elixir
attesto_routes(
  userinfo: false,
  openid_configuration: false
)
```

```elixir
config :my_app, AttestoPhoenix.Config,
  openid_provider: false,
  scopes_supported: ["api.read"]
```

These flags are compile-time route-mount controls; metadata is built later from
runtime `AttestoPhoenix.Config`. Every route-mount option must expand at compile
time to `true` or `false`; runtime expressions and truthy non-booleans are
rejected. They do not enable OIDC. `userinfo: false` removes both local UserInfo
verbs. `openid_configuration: false` removes only the OIDC Provider Metadata
route; the RFC 8414 authorization-server document remains mounted and its
contents are unchanged. When both bundled OIDC routes are disabled, compilation
warns unless the host config explicitly declares `openid_provider: false` (an
OAuth-only server) or `openid_provider: true` (an OIDC provider whose replacement
routes live elsewhere).

### UserInfo metadata

UserInfo metadata keeps explicit host intent separate from a mechanically
derived local endpoint:

- `userinfo_endpoint: nil` preserves the released behavior and omits the member.
- `userinfo_endpoint: :derived` advertises the URL derived from `:issuer` and
  `:userinfo_path`. When `userinfo: false`, the retained Provider Metadata route
  suppresses this value only if it is route-equivalent to the removed bundled
  route.
- An explicit HTTPS URL is authoritative and always remains advertised,
  including at the same origin and path. This is the supported form when a host
  replaces the bundled UserInfo controller or serves UserInfo elsewhere.

For example, a host can remount its own implementation at the canonical path
without losing discovery:

```elixir
scope "/" do
  pipe_through :attesto_phoenix_config
  attesto_routes(userinfo: false)
  get "/oauth/userinfo", MyAppWeb.UserInfoController, :show
end
```

```elixir
config :my_app, AttestoPhoenix.Config,
  userinfo_endpoint: "https://issuer.example/oauth/userinfo"
```

The derived-path comparison models Phoenix/Plug dispatch rather than generic
URI cleanup: adapters discard empty path segments, Phoenix decodes each request
segment once, and `.`/`..` segments remain significant. It therefore handles
leading, repeated, and trailing slashes, percent-encoded request segments,
static or dynamic surrounding scopes, non-default ports, and forwarded router
mounts without conflating a distinct route with the removed one.

A dynamic macro `:prefix` is not available to the root Provider Metadata
request. Consequently, `userinfo: false` with retained OpenID configuration
rejects a dynamic `:prefix` at compile time instead of silently advertising a
dead derived endpoint. Put the dynamic portion in a surrounding Phoenix scope,
where the metadata request realizes the same scope, or also set
`openid_configuration: false`. Static prefixes remain supported.

OIDC conformance for features such as CIBA, logout, and session management
relies on Provider Metadata, so those deployments must keep OpenID
configuration enabled unless the host serves equivalent metadata separately. A
dynamically discovered and dynamically registered OpenID Provider that issues
access tokens must still satisfy OIDC's Discovery and UserInfo requirements;
these independent macro controls do not make every route combination an
OIDC-conformant deployment. If OpenID configuration is disabled, any configured
UserInfo endpoint is advertised nowhere unless the host publishes an equivalent
Provider Metadata document.

## Path-bearing issuers

The bundled well-known routes are the standards-derived forms for an
origin-only issuer such as `https://issuer.example`. If the issuer contains a
path, OIDC Discovery and RFC 8414 derive two different path-bearing well-known
locations; mount those routes explicitly instead of using the macro's fixed
root discovery routes. Because the macro always owns its RFC 8414 route, a
path-bearing issuer requires a manually declared route catalog rather than
adding duplicate discovery routes alongside `attesto_routes/1`. Derived
endpoint URLs are likewise resolved against the issuer *origin*: the issuer's
path is not prepended, so a path-bearing issuer must also set
`:oauth_path_prefix` (or the per-endpoint path overrides) so the advertised
endpoints sit under its path.

## Route table

`attesto_routes/1` mounts:

- `GET  /.well-known/oauth-authorization-server` (RFC 8414 metadata)
- `GET  /.well-known/openid-configuration` (OIDC Discovery metadata; omitted
  with `openid_configuration: false`)
- `GET  /.well-known/jwks.json` (RFC 7517 JWK Set)
- `GET  /.well-known/oauth-protected-resource` (RFC 9728 metadata)
- `GET  /oauth/authorize` and `POST /oauth/authorize`
- `POST /oauth/token`
- `POST /oauth/par` (RFC 9126)
- `POST /oauth/revoke` (RFC 7009)
- `POST /oauth/introspect` (RFC 7662)
- `POST /oauth/register` (RFC 7591, only with `registration: true`)
- `GET`, `PUT` and `DELETE /oauth/register/:client_id` (RFC 7592, with
  registration; `registration_read: false` and `registration_update: false`
  omit `GET` and `PUT`)
- `GET  /oauth/userinfo` (omitted with `userinfo: false`)
- `POST /oauth/userinfo` (omitted with `userinfo: false`)
- `POST /oauth/bc-authorize` (CIBA, only with `attesto_routes(ciba: true)`)
- `POST /oauth/device_authorization` (RFC 8628, only with `device: true`)
- `GET  /oauth/device_verification` and `POST /oauth/device_verification` (device user-code entry, with `device: true`)
- `GET  /oauth/end_session` and `POST /oauth/end_session` (RP-Initiated Logout, only with `logout: true`)
- `GET  /oauth/check_session` (Session Management `check_session_iframe`, only with `session_management: true`)


The credential, presentation, status-list and federation routes are listed in
[Verifiable credentials](verifiable_credentials.md). The registration
management routes are listed in
[Dynamic client registration](dynamic_registration.md).

Discovery and JWKS are public. The token endpoint supports the
authorization-code, refresh-token, client-credentials, OAuth token-exchange
(RFC 8693), and JWT-assertion (`jwt-bearer`, RFC 7523) grants, plus the device,
CIBA and pre-authorized-code grants when those features are enabled. How the
token, PAR, revocation and introspection endpoints authenticate clients is
covered in
[Client authentication and sender-constrained tokens](client_authentication.md).

After mounting, fetch `/.well-known/oauth-authorization-server` and
`/.well-known/openid-configuration` and confirm that every advertised endpoint
URL points at a mounted route.
