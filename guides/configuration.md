# Configuration

`AttestoPhoenix.Config` holds every setting the controllers, plugs and stores
read. Application policy (clients, principals, scopes, consent, claims, audit)
is supplied through callbacks. This guide shows the overall shape, how a
request finds its config, and the host callbacks most installations write.
`AttestoPhoenix.Config` documents every key, its type and its default.

## A configuration at a glance

```elixir
# config/config.exs
# Points controllers and Ecto-backed stores at the host application.
config :attesto_phoenix,
  otp_app: :my_app,
  repo: MyApp.Repo

config :my_app, AttestoPhoenix.Config,
  # --- required ---
  issuer: "https://auth.example.com",
  audience: "https://api.example.com",
  keystore: MyApp.Keystore,            # implements Attesto.Keystore
  repo: MyApp.Repo,                    # Ecto.Repo for the token stores
  principal_kinds: {MyApp.OAuth.PrincipalStore, :principal_kinds},

  # host policy modules (preferred install surface)
  client_store: MyApp.OAuth.ClientStore,
  principal_store: MyApp.OAuth.PrincipalStore,
  scope_policy: MyApp.OAuth.ScopePolicy,
  consent_policy: MyApp.OAuth.ConsentPolicy,
  claims_provider: MyApp.OIDC.ClaimsProvider,
  event_sink: MyApp.OAuth.Events,

  # --- optional policy ---
  openid_provider: true,
  scopes_supported: ["profile", "email", "read:*", "write:*"],
  protected_resource_scopes_supported: ["read:*", "write:*"],
  send_error: &MyApp.OAuthErrors.render/3,
  #   (conn, status, body_map -> conn), optional custom OAuth error envelope
  client_auth_signing_algs: Attesto.SigningAlg.fapi_algs(),
  client_auth_enforce_fapi_alg_policy: true,
  request_object_policy: Attesto.RequestObject.Policy.generic(),

  # --- optional deployment + features ---
  # Incoming request transport gate only; issuer and advertised endpoint URLs
  # remain HTTPS-only regardless of this value.
  require_https: true,
  trusted_proxies: ["10.0.0.0/8"],     # honor X-Forwarded-* only from these
  resource_origin: "https://api.example.com", # DPoP htu origin at protected resources
  access_token_ttl: 900,
  refresh_token_ttl: 1_209_600,
  refresh_token_max_lifetime: nil,      # optional fixed family limit, seconds
  refresh_token_expiration_metadata: false, # experimental refresh-expiration draft03
  refresh_token_rotation_grace_seconds: 60,
  schema_prefix: nil,                   # Ecto/repo connection default/search_path (often `public`)
  sweep_interval_ms: 60_000,
  authorization_code_ttl: 60,
  authorization_grant_id_claim: "https://api.example.com/claims/oauth_grant_id",
  dpop_enabled: true,
  # Experimental AS-wide policy from draft-ietf-oauth-as-metadata-dpop-required-00:
  dpop_bound_access_tokens_required: false,
  dpop_nonce_required: false,
  mtls_enabled: false,                 # RFC 8705 certificate-bound tokens
  # The terminator must overwrite, never append/forward, the client-cert header.
  # This callback is invoked only from trusted_proxies:
  forwarded_cert_der: &MyApp.TLS.forwarded_client_cert_der/1,
  client_certificate_chain_validated?: &MyApp.TLS.chain_validated?/2,
  token_endpoint_auth_methods_supported: ["private_key_jwt", "tls_client_auth"],
  client_mtls_metadata: &MyApp.OAuth.Clients.mtls_metadata/1,
  mtls_endpoint_aliases: %{
    "token_endpoint" => "https://mtls.auth.example.com/oauth/token"
  },
  registration_enabled: false,         # if true, also set registration callbacks and :consent

  # RFC 8707 resource indicators (optional)
  resource_indicators: [
    allowed_resources: ["https://api.example.com/a", "https://api.example.com/b"],
    allowed_resources_for: {MyApp.OAuth, :resources_for},  # optional per-client (client -> [uri])
    default_resources_for: {MyApp.OAuth, :default_resources} # optional (client, scope -> [uri]) when no resource is sent
  ]
```

`mix attesto_phoenix.install` writes a smaller block than this one and stubs
the host modules. The [example configurations](examples.md) show complete
minimal setups for a confidential client, a public PKCE client and a native
app.

Settings with their own guide:

| Keys | Guide |
| --- | --- |
| `refresh_token_*`, `:refresh_successor_secret`, `:build_refresh_principal` | [Refresh tokens](refresh_tokens.md) |
| `:authorization_grant_id_claim`, `:authorization_code_completion`, `:authorization_code_private_context` | [Authorization-code hooks](authorization_code.md) |
| `:resource_indicators` | [Resource indicators](resource_indicators.md) |
| `:client_native?`, `:native_apps`, `:client_id_metadata` | [Native apps and Client ID Metadata Documents](native_apps.md) |
| `:registration_enabled`, `:registration_grant_types` | [Dynamic client registration](dynamic_registration.md) |
| `dpop_*`, `mtls_*`, `:client_auth_signing_algs`, `:client_assertion_audiences`, `:request_object_policy`, `:introspection_authorize` | [Client authentication and sender-constrained tokens](client_authentication.md) |
| `:resource_origin`, `:htu`, `:resource_metadata`, `:bearer_methods_supported` | [Protecting resources](protecting_resources.md) |
| `:issuer`, `:trusted_proxies`, `:require_https` | [Proxy and canonical host](proxy_canonical_host.md) |
| `:code_store`, `:refresh_store`, `:nonce_store`, `:replay_check`, `:par_store`, `:schema_prefix`, `:sweep_interval_ms` | [Database, sweeper and clustering](database.md) |
| `:send_error`, `:www_authenticate`, `:no_store` | [Error envelope hooks](error_envelope.md) |
| `:access_token_keystore`, `:post_quantum_signatures` | [Post-quantum deployment](post_quantum.md) |

## Building and resolving the config

Build the validated struct wherever you need it:

```elixir
config = AttestoPhoenix.Config.from_otp_app(:my_app)
```

Required keys are validated at build time so misconfiguration fails fast.
Protocol controllers require the validated `%AttestoPhoenix.Config{}` in
`conn.private[:attesto_phoenix_config]`, and endpoints needing core protocol
metadata require the matching derived `%Attesto.Config{}` in
`conn.private[:attesto_protocol_config]`. `AttestoPhoenix.Plug.PutConfig` is the
reference implementation that performs that resolution for mounted routes and
places both configs in `conn.private`. A custom plug may assign them directly,
but a preinstalled protocol config must equal
`AttestoPhoenix.Config.to_attesto_config(host_config)` exactly.
Direct mTLS adapters expose the authenticated certificate through peer data;
TLS terminators configure `:forwarded_cert_der` plus `:trusted_proxies`.

## Host policy modules

The installer groups host-owned callbacks by concern, one behaviour module
each:

- **client registry** -> `:client_store`, an `AttestoPhoenix.ClientStore`
  (`load_client`, `verify_client_secret`, `verify_dummy_client_secret`,
  `client_auth_method`, `client_grant_types`, `client_jwks`, client metadata)
- **principals** -> `:principal_store`, an `AttestoPhoenix.PrincipalStore`
  (`load_principal`, `build_principal`, `build_refresh_principal`, principal
  kinds)
- **scope policy** -> `:scope_policy`, an `AttestoPhoenix.ScopePolicy`
  (`authorize_scope`, supported scopes)
- **login / consent** -> `:consent_policy`, an `AttestoPhoenix.ConsentPolicy`
  (`authenticate_resource_owner`, `consent`)
- **claims** -> `:claims_provider`, an `AttestoPhoenix.ClaimsProvider`
  (`build_userinfo_claims/3`, `build_id_token_claims/4`)
- **audit / telemetry** -> `:event_sink`, an `AttestoPhoenix.EventSink`
  (`on_event`)
- **dynamic registration** -> `:registration`, an
  `AttestoPhoenix.RegistrationStore` (only with registration)

Flat callback keys such as `:load_client`, `:verify_client_secret`, `:client_auth_method`,
`:client_jwks`, `:load_principal`, and `:authorize_scope` are still accepted and
take precedence when present. Use them for small installs or targeted overrides;
use behaviour modules for production wiring.

Each presented authentication method must match the client's registered
`token_endpoint_auth_method`. A host with confidential clients exposes that
trusted value with `ClientStore.client_auth_method/1` or the flat
`:client_auth_method` callback. Missing or invalid method data fails closed;
Basic and POST are distinct methods.

The token endpoint refuses `client_credentials`, token exchange and JWT bearer
to a client whose `client_grant_types` list does not name them.

Other deployment callbacks remain flat because they are endpoint mechanics, not
domain policy: `:send_error`, `:www_authenticate`, `:no_store`, `:cert_der`,
`:require_https`, and `:trusted_proxies`.

## Login and consent callbacks

The host owns resource-owner authentication and the consent screen. The
authorization endpoint calls `authenticate_resource_owner` and `consent`, and
`AttestoPhoenix.Interaction` carries a request across a detour to a login or
consent page.

- `AttestoPhoenix.Interaction.park/2` stores the request; the page returns the
  browser to `/oauth/authorize?resume=<id>`. Parking again after a login resume
  preserves the original parameters and park time.
- `AttestoPhoenix.Interaction.request_params(conn)` returns the parked
  parameters on resume, or the request's query and parsed body parameters
  otherwise. For PAR it returns the front-channel `request_uri`, which is
  resolved again on resume; use the validated `request` argument for resolved
  protocol fields.
- `AttestoPhoenix.Interaction.decide/4` requires an `Origin` header that names
  the issuer's origin. Serve the consent page from the issuer's origin with
  `Referrer-Policy: strict-origin`. A page with `Referrer-Policy: no-referrer`
  makes the browser send `Origin: null`, which is refused, as is a request with
  no `Origin` and one from the origin the request reached when that is not the
  issuer's. A development server sets its issuer to the origin it serves. A
  host's logout-confirmation handler can apply the same rule with
  `AttestoPhoenix.Interaction.same_origin_request?/1`.

For `prompt=login`, the authentication callback must return `auth_time` at or
later than `auth_opts.parked_at` on an interaction resume. Fresh requests allow
`AttestoPhoenix.Interaction.reauthentication_allowance_seconds/0` (60 seconds)
before arrival, as the interactive `max_age` check does. The host still owns
reauthentication; unusable timestamps are logged and produce `server_error`
(OpenID Connect Core §3.1.2.3). `prompt=login` requires authentication at or
after the first park even when the request is parked again for consent. See
`AttestoPhoenix.Interaction` for a consent callback example and the freshness
rules.

A public client's authorization request, a request carrying credential
`authorization_details`, and any server with dynamic registration and the
`authorization_code` grant each need an explicit `:consent` callback.

## Scope and subject policy

`:authorize_scope` decides which scopes a client may request. It can also see
the requested resources, so a host can require exactly one resource for a
dynamically registered public client:

```elixir
authorize_scope: fn client, scope, resources ->
  if client.dynamically_registered? and client.public? and length(resources) != 1 do
    {:error, :invalid_target}
  else
    {:ok, scope}
  end
end
```

The callback receives `[]` when no resource was supplied. It runs before
resource-owner authentication and again at the token endpoint. Its two-argument
form remains available for policies that do not need resources.

Use `:authorize_subject_scope` for the authenticated principal's ceiling:

```elixir
authorize_subject_scope: fn client, subject, scope, resources ->
  if MyPolicy.resources_allowed?(client, subject, resources) do
    {:ok, Enum.filter(scope, &MyPolicy.scope_allowed?(client, subject, &1))}
  else
    {:error, :invalid_target}
  end
end
```

This callback runs after authentication on every authorization pass, including
resume with a different signed-in principal. Consent and the issued code receive
the narrowed scope. It cannot add scopes, including when scope is empty.

The same ceiling applies to the device grant and CIBA. For the device grant,
`subject` is the map from `:authenticate_device_user`; the verification page
shows the narrowed scope and approval grants no more than it. For CIBA it runs
before the request is stored, and `subject` is only `%{subject: sub}`.

## Browser applications

[RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html) recommends a backend
for frontend where the backend keeps OAuth tokens and authenticates as a
confidential client using Authorization Code with PKCE. Give its session cookie
`Secure` and `HttpOnly`, prefer `SameSite=Strict`, `Path=/`, and a `__Host-`
name without `Domain`. Protect cookie-authenticated application actions against
CSRF and restrict proxy destinations. For public browser clients, enforce PKCE,
exact registered redirects, and refresh rotation with inactivity expiry or a
fixed family limit. The host owns browser sessions and authorization screens.
