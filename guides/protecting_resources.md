# Protecting resources

`AttestoPhoenix.Plug.Authenticate` and `AttestoPhoenix.Plug.RequireScopes`
protect a host's own API routes with the access tokens this server issues.

## The plugs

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

`AttestoPhoenix.Plug.Authenticate` verifies the Bearer JWT, enforces DPoP and
mTLS binding when enabled, resolves the subject via `:load_principal`, emits
neutral `:auth_succeeded` / `:auth_denied` events through `:on_event`.

When `conn.private[:attesto_phoenix_config]` is present, that validated request
config is authoritative; plug `:config`/`:otp_app` options are used only when
the request-private value is absent. A malformed request-private value fails
closed rather than falling back to global application configuration. Mount
`AttestoPhoenix.Plug.PutConfig` in the pipeline when the plug should use a
request-specific profile.

The plug assigns:

- `conn.assigns.attesto_claims` - the verified JWT claims
- `conn.assigns.attesto_principal` - the host principal returned by
  `:load_principal`
- `conn.assigns.attesto_context` - a neutral `%{subject, client_id, scope,
  claims, cnf, principal}` map

Bearer credentials default to the `Authorization` header only, matching
`bearer_methods_supported: ["header"]` in protected-resource metadata. Configure
`bearer_methods_supported: ["header", "body"]` only for resource servers that
intentionally accept RFC 6750 form-body `access_token` credentials.

`AttestoPhoenix.Plug.RequireScopes` enforces route-level scope authorization
using `Attesto.Scope` grant-form algebra. It accepts either a single scope
string or a list of required scopes.

## Access-token lifetime and revocation

Access tokens are self-contained and stay valid until `exp`. `POST
/oauth/revoke` revokes refresh tokens and their families only: it answers
`200` for a presented access token without revoking it, and revoking a refresh
token does not invalidate access tokens already issued from that family. The
one access token the library tracks is the one returned with an authorization
code, which is revoked when that code is replayed. Keep `:access_token_ttl`
short, or check `jti` against your own denylist where a resource needs
immediate revocation.

`:load_principal` runs on every authenticated request, so a host can refuse a
locked or deactivated subject there.

## Protected-resource metadata

When `:resource_metadata` is set on the config, a 401 challenge carries that
static RFC 9728 `resource_metadata` pointer, preserving the single-resource
default. A host serving several protected resources can instead select the
correct pointer per request, or return `nil` when that surface has no applicable
metadata declaration:

```elixir
resource_metadata: "https://api.example/.well-known/oauth-protected-resource",
resource_metadata_resolver: {MyAppWeb.ResourceMetadata, :for_request}
```

```elixir
def for_request(%Plug.Conn{request_path: "/alpha"}) do
  "https://api.example/.well-known/oauth-protected-resource/alpha"
end

def for_request(%Plug.Conn{request_path: "/beta"}) do
  "https://api.example/.well-known/oauth-protected-resource/beta"
end

def for_request(_conn), do: nil
```

The resolver is authoritative when present; it does not fall back to the static
URL when it returns `nil`. An invalid runtime return is safely omitted rather
than turned into a challenge or a request-time exception. A static Config value
is validated by `AttestoPhoenix.Config.new/1`; a non-`nil` per-plug value is
validated when `AttestoPhoenix.Plug.Authenticate` is initialized (at compile
time under Phoenix's default Plug initialization mode). Explicit per-plug `nil`
remains a valid, authoritative omission. Function callbacks must accept one
argument, and MFA tuples must export the effective arity (the request plus any
extra arguments, which are appended after it). The explicit per-plug option
wins on core verification, TLS, revocation, and principal failures and skips
the resolver.

The resolver is trusted configuration. Return pinned or allowlisted HTTPS URLs;
do not construct a metadata authority from untrusted Host, forwarded, query, or
arbitrary header values. The returned URL is never fetched or used as a
redirect, and it is validated with the same HTTPS/host/no-fragment rules as the
static value before it can enter a quoted challenge. The resolver runs once per
protected-resource request — including requests that authenticate successfully,
since the pointer must be selected before verification renders any challenge —
so keep it fast and total. Resolver exceptions are not
rescued: a callback that raises propagates the exception and fails the request
(successful ones included) instead of rendering an authentication challenge.

The protected-resource integration still owns the actual RFC 9728 declarations.
Publish one document per exact resource identifier, with the path-inserted
well-known URI and matching `resource`
member; do not collapse multiple identifiers into a root document. When no
resource owns the origin root, use `protected_resource_root: false` and let the
per-resource integration mount only the documents it owns. The root and optional
single path-inserted document mounted by `attesto_routes/1` are two locations for
one resource and share one `protected_resource_scopes_supported` catalog. Use
the per-resource integration when different resources need different scope
catalogs.

## Cookie and custom credentials

For first-party web flows, keep cookie semantics in your app and pass a generic
credential extractor to the plug:

```elixir
plug AttestoPhoenix.Plug.Authenticate,
  credential_from_conn: &MyAppWeb.Auth.access_token_from_cookie/1
```

The extractor returns `{:ok, :bearer, token}`, `{:ok, :dpop, token}`, or
`:missing`. Attesto still verifies the token through the same JWT/DPoP/mTLS
path; the cookie format and CSRF policy remain host concerns.

## DPoP target URI

A DPoP proof signs the URI of the request it was made for (`htu`, RFC 9449
§4.3). At a protected resource the URI a proof is compared against comes from,
in order: a per-plug core `:htu` or `:origin` override on
`AttestoPhoenix.Plug.Authenticate`, the configuration's `:htu` callback, the
configuration's `:resource_origin` followed by the request path, and otherwise
the URL derived from the request through `:trusted_proxies`. That last form
uses the request `Host` header (or the forwarded host from a trusted proxy),
so a server that answers more than one `Host` accepts a DPoP-bound token
together with a proof made for another server. Pin the origin with one value:

```elixir
config :my_app, AttestoPhoenix.Config,
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  resource_origin: "https://api.example.com"
```

`:resource_origin` is the resource server's own origin, not the issuer's. It
applies to every protected resource that uses the configuration, including the
bundled UserInfo and credential endpoints; when those are served on another
origin than the host's resources, set `:htu` instead, or pin each route with
`plug AttestoPhoenix.Plug.Authenticate, origin: "https://api.example.com"`.

[Proxy and canonical host](proxy_canonical_host.md) covers the same settings
for a deployment behind a reverse proxy.

## Sender constraint at the resource

When `dpop_bound_access_tokens_required: true`, protected resources using the
same configuration refuse Bearer presentation and return an algorithm-bearing
DPoP challenge. A client certificate accompanying a valid DPoP-bound token is
rejected by default; see
[Client authentication and sender-constrained tokens](client_authentication.md#requiring-dpop-for-every-token).

In a deployment with more than one node, DPoP replay and nonce state must be
shared; see [Replay and nonce stores in production](replay_nonce_production.md).

## Req DPoP clients

`attesto_phoenix` is the server-side Phoenix layer. If you also use
[`Req`](https://hex.pm/packages/req) for OAuth clients in tests or internal
tooling, [`req_dpop`](https://hex.pm/packages/req_dpop) generates RFC 9449 DPoP
proofs that interoperate with `AttestoPhoenix.Plug.Authenticate`. It is not a
runtime dependency of this package; `attesto_phoenix` uses it only in tests as
an external client compatibility check.
The [Livebook demo](../notebooks/attesto_phoenix_demo.livemd) runs a
resource server against a `Req` + `req_dpop` client.
