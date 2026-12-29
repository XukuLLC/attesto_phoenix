# Native apps and Client ID Metadata Documents

## Native apps (RFC 8252)

[RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252) (BCP 212) profiles
OAuth for applications installed on the end user's own device. Most of it binds
the *client*; the authorization server's obligations are narrow, and they are
all keyed on one host-supplied fact — a `:client_native?` callback saying this
client is an installed app:

```elixir
config :my_app, AttestoPhoenix.Config,
  client_native?: {MyApp.OAuth, :client_native?}   # (client -> boolean), default false
```

A client the callback returns `true` for gets the RFC 8252 profile. No other
client is affected, and a deployment that never wires the callback has no
native clients.

Marking a client native applies three rules to it:

- **Loopback interface redirection (§7.3).** A native app that cannot use a
  private-use URI scheme binds an ephemeral loopback port at runtime, so its
  `http://127.0.0.1/...` or `http://[::1]/...` redirect URI matches the
  registered one on **any port**, while scheme, host, path, and query still
  compare exactly. Nothing else relaxes — `https`, private-use schemes, remote
  hosts, non-native clients, and the hostname `localhost` (§8.3 discourages it)
  all stay byte-exact, and an unmatched redirect URI is still refused directly
  rather than redirected to. §7.3 states this as a MUST, which is why it takes
  no further opt-in.
- **PKCE is required (§8.1).** Forced for a native client regardless of the
  global `:require_pkce` flag. (`S256` is required and `plain` rejected for
  every client already.)
- **No client secret (§8.4).** A native client may only authenticate at the
  token endpoint with `none`. Presenting `client_secret_basic`,
  `client_secret_post`, or `private_key_jwt` is rejected — a credential shipped
  inside an installed binary is readable by anyone who has the app, so accepting
  it authenticates possession of the app rather than possession of a secret. The
  one exception is a native client you *explicitly* mark confidential
  (`client_public?` returning `false`), which is §8.4's carve-out for
  per-instance credentials issued by dynamic registration.

Before marking a client native:

1. Where no `:client_public?` callback is configured at all, a native client
   counts as public — so marking it native both refuses its secret and admits
   it on `none` + PKCE.
2. A native public client uses its registered `none` authentication method at
   PAR and supplies its `client_id`. PAR still requires PKCE and exact redirect
   URI validation, and confidential clients must use their registered method.
3. §7.3 is the only rule here that *widens* a check, and exact redirect-URI
   matching is assumed by the OpenID Connect and FAPI profiles. A deployment
   certifying against those normally has no native clients and marks none.
   `native_apps: [loopback_redirect: false]` forbids the exception
   server-wide.

Two further rules are opt-in, because they apply server-wide rather than
expressing a per-client fact:

```elixir
config :my_app, AttestoPhoenix.Config,
  native_apps: [
    loopback_include_localhost: true,
    reject_embedded_user_agents: true
  ]
```

- **`loopback_include_localhost: true`** accepts a varying port for a registered
  `http://localhost/...` loopback redirect while keeping scheme, hostname,
  path, and query exact. RFC 8252 §8.3 prefers literal loopback IP addresses,
  so the default remains `false`; enable it for deployed native clients that
  publish a portless `localhost` callback and bind an ephemeral port at runtime.
  `localhost` never cross-matches `127.0.0.1` or `[::1]`.
- **`reject_embedded_user_agents: true` (§8.12)** refuses an authorization
  request that appears to come from an in-app webview, whose host application
  can read the page and capture the user's credentials. Detection is a
  `User-Agent` heuristic
  (`AttestoPhoenix.RequestContext.embedded_user_agent?/1`), so it produces false
  positives and is trivially spoofable — defense in depth, not a boundary, which
  is why it is opt-in. It applies to every client, since the embedding
  application need not be the OAuth client.

Serving the platform association files (`apple-app-site-association`,
`assetlinks.json`) that claim HTTPS app links is app distribution, not OAuth,
and is left to the host.

The [example configurations](examples.md#installed-native-app-rfc-8252)
include a complete native-app setup.

## Client ID Metadata Documents

Some clients identify themselves with an HTTPS Client ID Metadata Document URL
instead of a row in the host client registry. Enable CIMD only when that client
class is required:

```elixir
config :my_app, AttestoPhoenix.Config,
  client_id_metadata: [
    enabled: true,
    allowed_hosts: ["client.example"]
  ],
  native_apps: [loopback_include_localhost: true]
```

The default CIMD fetcher requires the package's optional `Req` dependency. Its
production transport opens a bounded one-shot Mint connection to the screened
IP, so attacker-selected hostnames do not create persistent Finch pools. The
resolver validates the HTTPS client ID, applies DNS/IP SSRF controls, bounds the
document and total request time, validates redirect URIs and keys, and caches
only the validated result. Keep `allowed_hosts` narrow when the clients are
known in advance. The `localhost` option affects only redirect matching; it
does not allow loopback client-metadata URLs or weaken the outbound fetch guard.

A CIMD key proves control of the metadata URL; it does not register a
confidential client. Attesto therefore treats every CIMD client as public for
grant eligibility. A document may still use `private_key_jwt` where CIMD is
accepted, but it cannot use confidential-only grants, introspection, or CIBA.
The token endpoint also enforces the document's `grant_types` declaration.

The [Identity Assertion grant guide](identity_assertion_grant.md#clients-that-present-client-id-metadata-documents)
covers Client ID Metadata Document clients that use the `jwt-bearer` grant.
