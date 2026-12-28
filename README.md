# AttestoPhoenix

[![Hex.pm](https://img.shields.io/hexpm/v/attesto_phoenix)](https://hex.pm/packages/attesto_phoenix)
[![Hexdocs.pm](https://img.shields.io/badge/docs-hexdocs.pm-blue)](https://hexdocs.pm/attesto_phoenix)
[![Elixir CI](https://github.com/XukuLLC/attesto_phoenix/actions/workflows/elixir.yml/badge.svg)](https://github.com/XukuLLC/attesto_phoenix/actions/workflows/elixir.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](https://github.com/XukuLLC/attesto_phoenix/blob/main/LICENSE)
[![Elixir](https://img.shields.io/badge/elixir-%E2%89%A5%201.18-purple)](https://elixir-lang.org)
[![OpenID Certified](https://img.shields.io/badge/OpenID-Certified-F78C40)](https://openid.net/certification/certified-openid-connect-implementations/)

An opinionated Phoenix/Ecto OAuth 2.0 / OIDC authorization server on top of
[attesto](https://hex.pm/packages/attesto).

The Attesto family also includes:

- [`attesto`](https://hex.pm/packages/attesto) — the transport-neutral OAuth,
  OIDC, FAPI, DPoP, and mTLS engine beneath this package.
- [`attesto_client`](https://hex.pm/packages/attesto_client) — OAuth, OIDC, and
  FAPI client flows and verification.
- [`attesto_mcp`](https://hex.pm/packages/attesto_mcp) — the reusable
  Attesto-backed authorization boundary for custom MCP integrations.
- [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) — the
  batteries-included authenticated MCP server. It reuses this package's issuer,
  verification, revocation, principal, DPoP, and mTLS policy.

<a href="https://openid.net/certification/certified-openid-connect-implementations/"><img src="https://openid.net/wordpress-content/uploads/2016/04/oid-l-certification-mark-l-rgb-150dpi-90mm.png" alt="OpenID Certified" width="180" align="right"></a>

An authorization server built from `attesto` + `attesto_phoenix` is
[OpenID Certified](https://openid.net/certification/certified-openid-connect-implementations/)
to **FAPI 2.0 Security Profile Final — OP** and **FAPI 2.0 Message
Signing Final — OP** (`AttestoPhoenix 4.2.0` / `Attesto 2.6.1`, certified `2026-10-18`; `Attesto 1.0`, certified `2026-07-06`), **FAPI-CIBA — OP** (`Attesto 1.0`, certified `2026-07-08`), **OpenID Connect Basic — OP** (`Attesto 1.0.0`, certified `2026-07-04`) and
**Config — OP** (`Attesto 1.0`, certified `2026-07-08`), **RP-Initiated** and **Back-Channel Logout — OP** (`Attesto 1.0.0`, certified `2026-07-04`), **Front-Channel
Logout — OP** (`Attesto 1.0`, certified `2026-07-07`), and **Session Management — OP** (`Attesto 1.0`, certified `2026-07-07`) — the first Elixir provider with
FAPI 2.0 certification.

[![FAPI 2.0 Certified — AttestoPhoenix 4.2.0 / Attesto 2.6.1 (2026-10-18)](https://img.shields.io/badge/FAPI_2.0-Certified_(v4.2.0_/_v2.6.1,_2026--10--18)-F78C40)](https://openid.net/certification/certified-fapi-2-0-op-security-profile-final-message-signing-final/)
[![FAPI-CIBA Certified — Attesto 1.0 (2026-07-08)](https://img.shields.io/badge/FAPI--CIBA-Certified_(v1.0,_2026--07--08)-F78C40)](https://openid.net/certification/certified-fapi-ciba-openid-providers-profiles/)
[![OpenID Connect Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-08)](https://img.shields.io/badge/OpenID_Connect-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-profiles/)
[![Logout Profiles Certified — Attesto 1.0.0 / 1.0 (2026-07-04 / 2026-07-07)](https://img.shields.io/badge/Logout_Profiles-Certified_(v1.0.0,_2026--07--04)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![Session Management Certified — Attesto 1.0 (2026-07-07)](https://img.shields.io/badge/Session_Management-Certified_(v1.0,_2026--07--07)-F78C40)](https://openid.net/certification/certified-openid-providers-for-logout-profiles/)
[![OpenID4VCI 1.0 + HAIP 1.0 Issuer Certified — Attesto 2.2.2 / attesto_phoenix 3.5.1 (2026-10-06)](https://img.shields.io/badge/OpenID4VCI_1.0_%2B_HAIP_1.0-Issuer_Certified_(v2.2.2_/_v3.5.1,_2026--10--06)-F78C40)](https://openid.net/certification/certified-oid4vci-haip-final/)
[![OpenID4VP 1.0 + HAIP 1.0 Verifier Certified — Attesto 2.2.2 / attesto_phoenix 3.5.1 (2026-10-06)](https://img.shields.io/badge/OpenID4VP_1.0_%2B_HAIP_1.0-Verifier_Certified_(v2.2.2_/_v3.5.1,_2026--10--06)-F78C40)](https://openid.net/certification/certified-oid4vp-haip-final/)

The certified credential deployment uses `attesto` **2.2.2**,
`attesto_phoenix` **3.5.1**, and `attesto_client` **2.6.1** (certified `2026-10-06`). Its
**OpenID4VCI 1.0 + HAIP 1.0 issuer** coverage includes **SD-JWT VC** and
**ISO mdoc**, with both wallet-initiated and issuer-initiated authorization code
flows. Its **OpenID4VP 1.0 + HAIP 1.0 verifier** coverage includes both formats
with **`direct_post.jwt`** responses.

**attesto brings the protocol, attesto_phoenix brings transport + persistence;
you bring principals, keys, and policy.**

`attesto` is a transport-agnostic library of OAuth/OIDC primitives: JWT access
tokens, JWKS/key handling, DPoP, mTLS, PKCE, scope algebra, private-key client
assertions, signed request objects, JARM response JWTs, token introspection
primitives, and the token-lifecycle building blocks.
`attesto_phoenix` wires those primitives into a running server:

- HTTP endpoints (authorization, token, PAR, revocation, discovery, JWKS,
  UserInfo, protected-resource metadata, optional dynamic registration, plus the
  opt-in CIBA backchannel-authentication, device-authorization, end-session
  (RP-Initiated Logout), and check-session endpoints) mounted into your router
  with one macro. The authorization endpoint supports the default query response
  mode and the JARM JWT response modes; Back-Channel and Front-Channel Logout run
  alongside the end-session flow.
- Protected-resource plugs that verify Bearer JWTs and enforce DPoP / mTLS
  sender-constraint binding.
- Ecto-backed implementations of every mutable store the OAuth/OIDC flows need
  — authorization codes, refresh tokens, DPoP nonces, DPoP proof `jti` replay
  records, and Pushed Authorization Request (PAR) references — so a clustered or
  load-balanced deployment keeps no OAuth state per node.

Attesto owns the standards route catalog and protocol controllers; the host
chooses route mounts and route pipeline classes declaratively. It
deliberately does **not** own your client registry, principal store, secret
hashing, scope catalog, resource-owner authentication, consent, or audit log.
Those are application policy and are supplied through neutral configuration
callbacks.

## Post-quantum deployment

Run the endpoint and outbound clients on a patched OTP 29 runtime and prefer
the RFC 10024 `X25519MLKEM768` TLS group where all required infrastructure has
been tested. Registered ML-DSA signing and RFC 9881 certificate handling come
from `attesto` and remain opt-in; the FAPI 2.0 allowlist is unchanged. Existing
OID4VC and encrypted JOSE flows retain their standardized classical algorithms.
See the core
[post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md)
for audit, rollover, fallback, and compliance guidance.

For an RFC 9964 authorization-server lane, configure
`access_token_keystore: Attesto.Keystore.StaticAKP` and
`post_quantum_signatures: true` in `AttestoPhoenix.Config`. Leave `keystore`
on the registered classical key for ID tokens, JARM, logout tokens, signed
UserInfo, and signed introspection. The JWKS endpoint publishes both key
inventories, while OAuth and OIDC discovery continue to advertise only classical
algorithms for those client-facing artifacts. Keep the default opt-in `false`
for classical/FAPI lanes. See the
[Post-quantum deployment guide](guides/post_quantum.md) for the Phoenix
configuration walkthrough and the publish → verify → sign → retire rollover
sequence; do not switch access-token signing before resource servers have
refreshed the overlapping JWKS.

## What you can build with it

- **An API that AI assistants can connect to.** Assistant connectors — ChatGPT,
  Claude — authorize through OAuth: PKCE, dynamic client registration, pushed
  authorization requests, sender-constrained tokens, and protected-resource
  discovery. `attesto_phoenix` mounts that whole surface with one router macro,
  so your app can expose tools and data to an assistant without hand-rolling an
  OAuth server. Pair it with
  [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) for the MCP
  server, Phoenix installer, protected-resource metadata, and Attesto-backed
  authorization. Applications with a custom MCP transport can instead use the
  lower-level [`attesto_mcp`](https://hex.pm/packages/attesto_mcp) boundary.
- **Your own authorization server.** Issue short-lived, scoped JWT access tokens
  and OIDC ID tokens for first-party apps and machine clients, instead of
  outsourcing to a hosted identity provider.
- **A resource server that resists stolen tokens.** Verify access tokens locally
  — signature, issuer, audience, and DPoP / mTLS sender-constraint — with no
  token database or introspection call on the hot path, so a leaked bearer token
  alone can't call the API.
- **An EU digital-identity credential issuer and verifier.** Mount the
  OpenID4VCI issuer and OpenID4VP verifier endpoints for SD-JWT VC and ISO mdoc
  credentials — credential offers, the credential/nonce endpoints, DCQL
  presentation requests, `direct_post` responses, and Token Status List
  revocation — with support for the HAIP 1.0 profile. See
  [OpenID for Verifiable Credentials](#openid-for-verifiable-credentials-oid4vc--eu-wallet).

The standards each use case rests on are catalogued below and in
[the `attesto` core README](https://github.com/XukuLLC/attesto#rfc-coverage);
you don't need to track them to use the library.

## Positioning vs. attesto core

| Concern | `attesto` (core) | `attesto_phoenix` (this package) |
| --- | --- | --- |
| JWT mint/verify, JWKS, DPoP, mTLS, PKCE, scopes | yes | reuses core |
| `private_key_jwt`, signed request objects, JARM, token exchange primitives | yes | wires into endpoints |
| Grant orchestration primitives | yes | reuses core |
| HTTP endpoints + router macro | no | yes |
| Protected-resource plugs | core plug building blocks | Phoenix-friendly wrappers |
| Ecto-backed token stores | store *behaviours* only | Ecto *implementations* |
| Client registry, principals, keys, audit | no | supplied via callbacks |

If you only need the protocol primitives and want to build your own transport,
depend on `attesto` directly. If you want a batteries-included Phoenix
authorization server, use `attesto_phoenix`.

## Contents

- [Installation](#installation)
- [AttestoPhoenix 6.0 upgrade guide](guides/upgrade_6_0.md)
- [AttestoPhoenix 5.0 upgrade guide](guides/upgrade_5_0.md)
- [Upgrading to 4.22](#upgrading-to-422)
- [Upgrading to 4.5](#upgrading-to-45)
- [Upgrading to 4.3](#upgrading-to-43)
- [Upgrading to 4.2](#upgrading-to-42)
- [Upgrading to 4.0](#upgrading-to-40)
- [Quick start](#quick-start)
- [Upgrading from 2.x](#upgrading-from-2x)
- [3.0 schema-prefix cutover guide](guides/upgrade_3_0_schema_prefix.md)
- [Configuration](#configuration)
- [Mounting the routes](#mounting-the-routes)
  - [OpenID for Verifiable Credentials (OID4VC / EU wallet)](#openid-for-verifiable-credentials-oid4vc--eu-wallet)
- [Protecting resources](#protecting-resources)
- [Principal and resource policy](#principal-and-resource-policy)
- [Endpoint telemetry](#endpoint-telemetry)
- [Error log messages](#error-log-messages)
- [Database migration](#database-migration)
- [Guides and examples](#guides-and-examples)
- [Development](#development)
- [License](#license)

## Installation

Add `attesto_phoenix` to your dependencies:

```elixir
def deps do
  [
    {:attesto_phoenix, "~> 6.0"}
  ]
end
```

Requires `attesto >= 2.43.0 and < 3.0.0`.

For `prompt=login`, the authentication callback must return `auth_time` at or
later than `auth_opts.parked_at` on an interaction resume. Fresh requests allow
`AttestoPhoenix.Interaction.reauthentication_allowance_seconds/0` (60 seconds)
before arrival, as the interactive `max_age` check does. The host
still owns reauthentication; unusable timestamps are logged and produce
`server_error` (OpenID Connect Core §3.1.2.3).

In authentication and consent callbacks,
`AttestoPhoenix.Interaction.request_params(conn)` returns the parked parameters
on resume, or the request's query and parsed body parameters otherwise. For
PAR it returns the front-channel `request_uri`, which is resolved again on
resume; use the validated `request` argument for resolved protocol fields.

A consent page can use the existing `AttestoPhoenix.Interaction.park/2` and
return to `/oauth/authorize?resume=<id>`. Parking again after a login resume
preserves the original parameters and park time. `prompt=login` still requires
authentication at or after the first park. See `AttestoPhoenix.Interaction`
for a consent callback example and the freshness requirements.

To offer registration and deletion without read or update, mount:

```elixir
attesto_routes(registration: true, registration_read: false, registration_update: false)
```

Read and update remain mounted by default with `registration: true`. When
mounted but missing `:client_registration_metadata` or `:update_client`, they
now return `405 Method Not Allowed` to an authenticated client, with an empty
body and `Allow` listing configured, mounted methods for that client resource.
This replaces `400 invalid_client_metadata` for those missing callbacks
(RFC 7592 §2.1, §2.2; RFC 9110 §15.5.6, §10.2.1).

Set `render_end_session_error: fn conn, error -> ... end` to render logout
errors. The callback receives an `AttestoPhoenix.OAuthError` with library-owned
code, description, and status; request parameters are never copied into it.
The default HTML and JSON responses remain unchanged (RP-Initiated Logout §4).

With the Ecto refresh store, grace retries check the family under its rotation
lock, including a configured `:refresh_completion` callback. A refresh racing
revocation can still yield an access token minted immediately before revocation
commits. To serialize host eligibility changes with minting, run the completion
continuation inside the host transaction that checks and locks the relevant
host state, using the same order as revocation. Already issued access tokens
need their own expiry/introspection/denylist policy (RFC 7009 §2.1, §2.2).

Scheduled sweeps with `cluster_lock: {:advisory, key}` hold a session lock on one
checked-out connection and use a separate transaction for redaction and each
table deletion. `sweep_once/2` remains inside a caller transaction. Sweeps skip
rows another transaction has locked and handle them on a later sweep. See
`AttestoPhoenix.Revocation` for the code/refresh-table lock order.

The optional Igniter installer needs `igniter` available while you run it. It is
not a runtime dependency of this package:

```elixir
def deps do
  [
    {:attesto_phoenix, "~> 6.0"},
    {:igniter, "~> 0.6", only: [:dev], runtime: false}
  ]
end
```

## Upgrading to 4.0

Version 4.0 changes the successful `:build_deferred_credential` callback result
so completed credentials always retain the holder binding proven by the
original request. It also requires Attesto 2.4.0 and the 3.7 replay-retention
migration. Read the [4.0 upgrade guide](guides/upgrade_4_0.md) before deploying;
it includes the callback example and the complete ordered migration commands
through 4.19 for a host upgrading to this release.

AttestoPhoenix 4.1 requires Attesto 2.5.0 for the shared outbound-address
policy used by Client ID Metadata retrieval.

## Upgrading to 4.2

AttestoPhoenix 4.2 requires Attesto 2.6.1 (2.7.0 from 4.2.2) and adds durable
delivery leases to the bundled Ecto logout-session store. Apply the generated
migration before starting 4.2 writers:

```bash
mix attesto_phoenix.gen.migration --upgrade 4.2 --repo MyApp.Repo
mix ecto.migrate
```

Rollout order: stop and drain token writers, apply the migration, then start
4.2 nodes once it has committed and retire the 4.1 nodes. The migration backfills
every existing row's `delivery_id` from its primary key and, when generated by
4.2.1 or later, leaves a database default on the column, so a 4.1 writer that
resumes inserting logout sessions after migration still succeeds and the 4.2
sweeper delivers those rows. A migration generated by 4.2.0 has no default;
add the default by hand while writers remain stopped, with your schema prefix
if you use one:

```sql
ALTER TABLE attesto_logout_sessions
  ALTER COLUMN delivery_id SET DEFAULT md5(random()::text || clock_timestamp()::text);
```

The migration backfills a stable delivery identifier for every existing row
and adds the lease and attempt columns and indexes used for atomic claim,
acknowledgement, release, crash recovery, and retry backoff. When the bundled
Ecto store is configured, `:sweep_interval_ms` must be positive and the
supervised `AttestoPhoenix.Store.Sweeper` must be running. Failed deliveries
use bounded exponential backoff, configured with
`logout: [retry_initial_delay_seconds: 30, retry_max_delay_seconds: 3_600]`.
The sweeper retries due work on or after its deadline at the next sweep and
verifies the lease columns when it starts. A custom
`Attesto.LogoutSessionStore` must implement `lease_targets/4`,
`acknowledge_targets/2`, and `release_targets/2`; configuration rejects an older
destructive-take implementation. Because the store contract does not provide
global pending-work enumeration, a custom store must also run its own
persistent retry scheduler and backoff policy.


## Upgrading to 4.3

AttestoPhoenix 4.3 requires Attesto 2.8.0 and needs no migration. Three
defaults now fail closed; each has an explicit setting for a deployment that
needs the old behaviour:

- Dynamic registration admits only `authorization_code`, `refresh_token`, and
  the device grant, and of those only the ones in `:grant_types_supported`; a
  server without device authorization does not start admitting the device
  grant. List any other registrable grant in `:registration_grant_types`,
  behind an admission control.
- `private_key_jwt` assertions at the token and backchannel endpoints must use
  the issuer as `aud`. Clients that send the token endpoint URL fail with
  `invalid_client` until they are updated or the URL is listed in
  `:client_assertion_audiences`; the
  `[:attesto_phoenix, :client_authentication, :legacy_assertion_audience]`
  event shows which clients still depend on it.
- Introspection returns `{"active": false}` to a caller that is neither the
  token's client nor named in its `aud`. A protected resource that introspects
  tokens for a resource identifier other than its `client_id` configures
  `:introspection_authorize`.

## Upgrading to 4.5

AttestoPhoenix 4.5 stores client- and request-supplied values without the
255-character limit the earlier generators gave their columns. With those
columns, a Client ID Metadata Document `client_id` longer than 255 bytes (the
resolver admits up to 2,048), a scope token or resource indicator longer than
255 characters, a CIBA `binding_message` of more than 255 characters (the
grapheme limit does not bound characters), or an `acr` value over 255
characters made the bundled Ecto stores raise `Postgrex.Error` 22001, and the
request failed with a 500. Generate and apply the 4.5 migration:

```bash
mix attesto_phoenix.gen.migration --upgrade 4.5 --repo MyApp.Repo
mix ecto.migrate
```

It changes `client_id` in the authorization-code, refresh-token, device-code,
CIBA, and logout-session tables, the refresh-token and CIBA `acr`, and the CIBA
`binding_message` to `text`, and the `scope`, `resource`, and `granted_scope`
lists to unbounded `varchar[]`. PostgreSQL applies both changes without
rewriting the tables, so each `ALTER TABLE` holds its `ACCESS EXCLUSIVE` lock
only briefly. Tables the installation never created are skipped. Keep writers
stopped while applying the migration, before rolling nodes. Its rollback
leaves the columns widened. Until it has run, a value over 255 characters still
fails in those stores. CIBA
`acr_values` entries keep their 255-byte limit, enforced at the backchannel
endpoint with `invalid_request`.

## Upgrading to 4.22

AttestoPhoenix 4.22 refuses requests that 4.21 accepted. It has no database
migration. A host makes four changes; the first three also work on 4.21, so
they can be deployed before the library is upgraded.

**Install the body reader.** A protocol `POST`, `PUT` or `PATCH` with a form or
JSON body is refused with a 400 unless
`AttestoPhoenix.DuplicateParameterGuard.read_body/2` read it, and a
`multipart` body on a protocol endpoint is always refused. Set the reader on
the endpoint's `Plug.Parsers`, as [Mounting the routes](#mounting-the-routes)
shows:

```elixir
plug Plug.Parsers,
  parsers: [:urlencoded, :multipart, :json],
  pass: ["*/*"],
  json_decoder: Phoenix.json_library(),
  body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
```

Delete `oauth_body_guard:` from the configuration; 4.22 raises at boot when it
is present. A test that passes a map of parameters to `Phoenix.ConnTest.post/3`
never reaches the reader and is refused as well. Send the encoded body:

```elixir
conn
|> put_req_header("content-type", "application/x-www-form-urlencoded")
|> post(~p"/oauth/token", URI.encode_query(params))
```

**Put authorization `POST` parameters in the body.** A `POST` to the
authorization endpoint with any query string is refused.

**Send `Referrer-Policy: strict-origin` on the consent page, from the issuer's
origin.** `AttestoPhoenix.Interaction.decide/4` requires an `Origin` header
that names the issuer's origin. A page with `Referrer-Policy: no-referrer`
makes the browser send `Origin: null`, which is refused, as is a request with
no `Origin` and one from the origin the request reached when that is not the
issuer's. A development server sets its issuer to the origin it serves. A
host's logout-confirmation handler can apply the same rule with
`AttestoPhoenix.Interaction.same_origin_request?/1`.

**State the node count where the local replay cache starts.** A host that
supervises `Attesto.DPoP.ReplayCache`, the default replay check for DPoP proofs
and jwt-bearer assertions, changes the child to
`{Attesto.DPoP.ReplayCache, single_node?: true}`. This one needs Attesto 2.26
and goes out with the upgrade. A deployment with more than one node sets
`replay_check: &AttestoPhoenix.Store.EctoReplayCheck.check_and_record/2` on
every node and does not supervise the cache.

Nodes on 4.21 and 4.22 run against the same database during a rolling deploy.
A 4.21 node keeps accepting what 4.22 refuses until it is replaced.

Two things a host reads change as well. `:authorization_failed` is emitted
once for every refused authorization request, consent denial and the
parameter checks included, and its `:result` is always the OAuth error code as
a string. `Logger.error` messages are fixed strings with their detail in
metadata; see [Error log messages](#error-log-messages).

## Quick start

For a new Phoenix app, start with the installer. It is idempotent and writes the
host-owned callback modules as stubs rather than guessing your client registry,
principal model, or authorization policy.

```bash
mix deps.get
mix attesto_phoenix.install
mix attesto_phoenix.gen.migration --repo MyApp.Repo
mix ecto.migrate
```

When the generated configuration keeps the bundled Ecto refresh store and its
positive retry grace, provision one stable `ATTESTO_REFRESH_SUCCESSOR_SECRET`
of at least 32 bytes before the first non-development boot. Config validation
rejects that combination when the secret is absent or too short; custom refresh
stores and strict zero-grace deployments do not need this Ecto-specific key.
Every node serving the same refresh-token families must use the same value.

Use `--oauth-path-prefix` when the OAuth endpoints should not live under
`/oauth`:

```bash
mix attesto_phoenix.install --oauth-path-prefix /mcp/oauth
```

The installer accepts `/oauth` or a prefix ending in `/oauth` only, with
slash-separated literal segments containing only letters, digits, `_`, or `-`.
The bundled router owns fixed `/oauth/*` endpoint tails. `/mcp/oauth` therefore
generates `attesto_routes(prefix: "/mcp")` and advertises the routes it mounts;
an arbitrary suffix such as `/auth` is rejected before any files change. If a
deployment needs a different suffix or a per-endpoint path override, mount the
matching routes manually and configure the advertised paths together.

For a fresh installation in a non-default PostgreSQL schema, pass the same
validated schema to the installer and migration generator:

```bash
mix attesto_phoenix.install --schema-prefix oauth
mix attesto_phoenix.gen.migration --repo MyApp.Repo --schema-prefix oauth
```

After the installer runs, fill in the generated callback modules and configure a
keystore. The rest of this README shows the same pieces explicitly so you can
review what the installer generated or wire them by hand.

## Upgrading from 2.x

Version 3.0 requires `attesto` 2.x. Upgrade both packages together, then
review any custom store modules against the new core contracts:

Drain every 2.x token writer before starting 3.0, even when the old deployment
used the default `public` schema. Version 3.0 adds durable refresh-family
revocation tombstones that 2.x nodes do not read or write, so mixed 2.x/3.0
writers are unsupported. Apply the generation-index migration and create/backfill
the tombstone table, then start 3.0 and re-enable traffic. A non-empty 2.x
`:table_prefix` value does not identify one runtime layout: the old migration
generator could create literal-prefixed tables in `public`, most runtime stores
used canonical public tables, and only the CIBA store and sweeper treated the
value as an Ecto schema prefix. Inventory the actual source for every table and
complete the stopped procedure in the [3.0 schema-prefix upgrade
guide](guides/upgrade_3_0_schema_prefix.md); do not infer it from configuration.

- A custom `Attesto.RefreshStore` must provide one atomic, family-serialized
  `rotate/4` transaction. It replaces the old multi-step consume/insert/
  successor flow and must commit the parent, child, retry state, and family
  revocation checks together.
- A custom `Attesto.DeviceCodeStore` must return the full entry from
  `lookup_user_code/1` and `get/1`, and implement atomic, time-aware
  `approve/3`, `deny/2`, `poll/2`, and `consume/2` transitions. Pass the
  `:now`/`:interval` values supplied in the callback options through the
  store's guards; do not reintroduce read-then-write decisions.
- Dynamic client registration uses the widened 3.0 default grant catalog,
  including OAuth token exchange. An explicit empty `grant_types_supported: []`
  or `token_endpoint_auth_methods_supported: []` remains empty; it does not
  fall back to the package defaults. Set an explicit narrowed catalog before
  deployment when token exchange must remain unavailable. From 4.3 the
  registration endpoint no longer accepts that whole catalog by default: it
  admits only `authorization_code`, `refresh_token`, and the device grant (see
  [Upgrading to 4.3](#upgrading-to-43)), and token exchange and other
  non-interactive grants need `:registration_grant_types`.
- Client-authentication method policy is exact in 3.0. In 2.14.2, an unset or
  empty `token_endpoint_auth_methods_supported` value did not restrict endpoint
  authentication, so mTLS could work when its callbacks were wired. In 3.0,
  `nil` defaults to `client_secret_basic`, `client_secret_post`,
  `private_key_jwt`, and `none`; `tls_client_auth` and
  `self_signed_tls_client_auth` are not implicit. Add either mTLS method to
  the list explicitly, together with its required callbacks, if the deployment
  retains it. Any non-`nil` list, including `[]`, is an exact allowlist, except
  that `attest_jwt_client_auth` remains conditional on trusted Wallet Provider
  keys.
- Optional CIBA, device-authorization, JWT-bearer, and pre-authorized-code
  features add their grant URNs only when `grant_types_supported` is `nil`.
  When migrating an explicit 2.14.2 list, add each enabled feature's exact URN
  yourself; 3.0 no longer widens an explicit catalog.

When upgrading to this release, generate and apply every missing milestone
below, in order. Keep every token writer stopped for the milestones through
4.5. The 4.19 migration only adds a nullable column and the 6.2 migration only
adds a table; apply each before rolling nodes to that release or later, with no
writer stop required. Follow the
[rolling-deploy steps](guides/consumer_migration.md#authorization-code-retention-upgrade)
and the [access-token link steps](guides/consumer_migration.md#access-token-link-upgrade).

Remove every legacy `:table_prefix` setting after the database inventory and
before running this command. The generator refuses that retired key even when
`--schema-prefix` is explicit, because the 2.x value cannot identify one safe
source layout.

```bash
# Use the configured schema_prefix; without one, the migration defers to the
# Ecto migrator/repo default (normally public). Keep that aligned with the
# runtime connection search path:
mix attesto_phoenix.gen.migration --upgrade 3.0 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.1 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.4 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.6 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.7 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.2 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.5 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.19 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 6.2 --repo MyApp.Repo

# Dedicated PostgreSQL schema:
mix attesto_phoenix.gen.migration --upgrade 3.0 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 3.1 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 3.4 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 3.6 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 3.7 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 4.2 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 4.5 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 4.19 --repo MyApp.Repo --schema-prefix oauth
mix attesto_phoenix.gen.migration --upgrade 6.2 --repo MyApp.Repo --schema-prefix oauth
```

The 3.0 file adds the unique `(family_id, generation)` index, creates the
durable `attesto_refresh_family_revocations` table, and backfills every
currently revoked family. The 3.1 file promotes the exact historical
`attesto_authorization_codes(code_hash)` unique index to the primary key used
by current releases. Each migration validates a pre-existing canonical object
before adopting it and aborts on a malformed or ambiguous layout. If lock
contention, duplicate generations, or a catalog check stops either migration,
keep writers stopped and investigate; never delete rows or replace an index
merely to make the migration pass. A DBA-managed deployment can review and
apply the generated files through its normal schema-change process.

Rollback is deliberately guarded. It refuses to drop a tombstone unless every
corresponding legacy refresh-token row exists and has `family_revoked = true`.
A missing row or a family with mixed true and false rows is rejected because
2.x cannot represent that durable revocation safely. Keep 3.x writers stopped
during rollback too. Before starting 2.x, also wait out the longest active
refresh retry deadline (or accept that an honest retry can be treated as reuse),
because 2.x cannot recover 3.x successor envelopes.

Never run the fresh create-table migration against an existing database.

Keep `AttestoPhoenix.Store.Sweeper` supervised after the host repo and set a
positive `:sweep_interval_ms`. The sweeper redacts expired recoverable successor
ciphertext and prunes expired TTL rows; a custom cleanup job must provide both
operations. It can register from its own `init/1` with
`AttestoPhoenix.Store.Sweeper.register_cleanup_worker/1` (or `/2` when
registering another PID). A registration for a still-live PID survives an
`:attesto_phoenix` application restart in the same VM; register again when that
worker itself restarts or on a new node boot. Upgrading to a release that
introduces the runtime monitor requires an application/node restart; hot code
reload alone does not start new OTP application children.

Durable family revocation tombstones are intentionally never swept. The
installer adds the packaged sweeper idempotently when rerun.

If the bundled `AttestoPhoenix.Store.EctoRefreshStore` retains the default
positive retry grace, set one stable `ATTESTO_REFRESH_SUCCESSOR_SECRET` of at
least 32 bytes in runtime configuration on every node before boot. Production
configuration leaves an absent or short value for
`AttestoPhoenix.Config.new/1` to reject only when that bundled store and
positive grace are selected. A custom refresh store or
`refresh_token_rotation_grace_seconds: 0` remains valid without a usable Ecto
successor secret.

## Configuration

All behavior is centralized in `AttestoPhoenix.Config`. Anything that is
inherently application policy is a neutral callback rather than a baked-in
assumption.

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
  # Experimental AS-wide policy from draft-emelia-oauth-as-metadata-dpop-required-00:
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

  # RFC 8707 resource indicators (optional; see below)
  resource_indicators: [
    allowed_resources: ["https://api.example.com/a", "https://api.example.com/b"],
    allowed_resources_for: {MyApp.OAuth, :resources_for},  # optional per-client (client -> [uri])
    default_resources_for: {MyApp.OAuth, :default_resources} # optional (client, scope -> [uri]) when no resource is sent
  ]
```

When `dpop_bound_access_tokens_required: true`, every token request must carry
a valid DPoP proof, every issued access token is DPoP-bound, and RFC 8414/OIDC
metadata advertises `dpop_bound_access_tokens_required: true`. Protected
resources using the same configuration also refuse Bearer presentation and
return an algorithm-bearing DPoP challenge. The option is off by default and
explicitly experimental because the individual Internet-Draft can change.
Enabling it also makes PKCE mandatory for authorization-code clients. Existing
unbound confidential-client refresh tokens remain redeemable only when the
refresh request supplies a valid DPoP proof; the newly issued access token is
bound to that proof. Public-client refresh-token families that were already
bound to a DPoP key retain their existing key-binding checks. Existing unbound
public-client refresh tokens cannot be refreshed once this policy is enabled:
a refresh request without a DPoP proof is refused with `invalid_request` (DPoP
proof missing), and a refresh request with a DPoP proof is refused with
`invalid_grant` because the stored token has no `dpop_jkt` and an unbound
public-client refresh token is never bound to whichever key presents it;
affected users re-authorize.

Do not combine the server-wide DPoP requirement with a per-client mTLS-bound
token requirement: a token carries one sender constraint, so the token endpoint
returns `invalid_client` for that contradictory client policy. The discovery
documents consequently omit `tls_client_certificate_bound_access_tokens` when
the server-wide DPoP requirement is enabled, even if mTLS client authentication
remains available. At protected resources, a client certificate accompanying a
valid DPoP-bound token is rejected by default; set the route-level core option
`allow_ambient_mtls: true` only when the TLS listener unavoidably supplies an
ambient certificate and the resource intentionally accepts that combination.

The bundled Ecto refresh store encrypts the retry record used by a non-zero
refresh-rotation grace period. Load its key from runtime configuration:

```elixir
# config/runtime.exs
config :attesto_phoenix,
  refresh_successor_secret:
    System.fetch_env!("ATTESTO_REFRESH_SUCCESSOR_SECRET")
```

Use at least 32 bytes and keep the value identical across every node and
deployment that serves the same refresh-token families. Changing or losing it
prevents recovery of an in-flight rotation retry. `AttestoPhoenix.Config`
refuses the bundled Ecto store with a non-zero grace period when this setting
is missing or too short. Set `refresh_token_rotation_grace_seconds: 0` only
when you intentionally prefer strict immediate reuse handling and do not need
retry recovery.

The grace period trusts whatever binds the refresh family. For a public client
that refreshes without DPoP, that is only its public `client_id`: anyone who
copied the previous refresh token can redeem it within the window, gets the
same successor as the legitimate client, and does not trigger family
revocation until a presentation after the window. Public clients that send
DPoP proofs get key-bound refresh tokens instead, and those using
certificate-bound tokens get refresh tokens bound to the certificate. Where public clients refresh
without DPoP and that exposure matters, use `0` or a shorter window. The installer writes an idempotent runtime entry with this
production fail-fast behavior and an explicitly development/test-only fallback.

Successor retry state written by this release uses an authenticated v2 envelope
bound to the parent hash, family, parent generation, child hash, and fixed
retry deadline. After a stopped cutover from 2.x to 3.0, the store also
accepts the v1 envelope (the package-wide authenticated-data value used by
older releases). Mixed 2.x/3.0 deployments are unsupported. That v1
compatibility path has a deliberately reduced binding: the
ciphertext is authenticated but is not cryptographically tied to its parent or
family, so the store additionally requires durable child lineage before it can
expose a recovered successor. Plaintext successor maps are never accepted from
the database. Complete the upgrade and allow the sweeper to redact v1 state;
new writes are always v2-bound.

When wiring the Ecto stores by hand, supervise the sweeper after your repo. It
removes expired rows and irreversibly redacts the encrypted successor on the
first scheduled sweep after its short retry window has passed:

```elixir
# lib/my_app/application.ex
children = [
  MyApp.Repo,
  {AttestoPhoenix.Store.Sweeper,
   config: AttestoPhoenix.Config.from_otp_app(:my_app)}
]
```

`mix attesto_phoenix.install` adds this child and the 60-second sweep interval
for you. A manual configuration using the bundled Ecto stores should do the
same; positive refresh retry grace additionally requires prompt successor-
ciphertext redaction from still-live refresh-token rows. Store mutations emit
a bounded asynchronous warning when no worker is registered.
Supervise one sweeper per independent `{repo, schema_prefix}` pair when the host
serves multiple request-scoped profiles; never share one sweeper across schemas
or start duplicate sweepers for the same pair. Use
`AttestoPhoenix.Store.Sweeper.verify_running!/1` in a readiness check. A trusted
equivalent cleanup process can register its live PID with
`AttestoPhoenix.Store.Sweeper.register_cleanup_worker/2`.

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

### Refresh inactivity and fixed family lifetime

`refresh_token_ttl` expires an unused token after the configured interval.
Set `refresh_token_max_lifetime` to additionally bound the entire family's
lifetime from its initial issuance. Each successor and retry retains that
original deadline, including when the configuration later increases either
limit. A fresh authorization creates a fresh family. Existing families without
a persisted deadline retain their inactivity policy.

The Ecto schema requires nullable `family_expires_at` and `attestation_jkt`
columns even when the maximum lifetime option is disabled. Existing installations must apply
`mix attesto_phoenix.gen.migration --upgrade 3.4 --repo MyApp.Repo` followed by
`mix ecto.migrate`. Upgrade every refresh-token writer before issuing
deadline-bound or attestation-bound families. Custom stores must preserve both
optional context keys and their values through rotation and encrypted retry recovery.

The same migration widens an existing CIBA `client_notification_token` column
to `TEXT`, allowing the specification's maximum of 1,024 characters. It skips
that change when the optional CIBA table is absent.

Attested clients bind each new refresh family to the verified Client Instance
Key from the attestation's `cnf` claim, independently of any DPoP key. The same
instance key is required for rotation and grace retries. Pre-upgrade attested
families do not contain this binding and fail closed; revoke them and have
their clients authorize again. The original attestation key cannot safely be
reconstructed from a replacement attestation during refresh.

`refresh_token_expiration_metadata: true` enables the experimental
[refresh-expiration draft03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03):
responses carrying a refresh token also report its actual remaining
`refresh_token_timeout`, and discovery declares `["token_timeout"]` in
`refresh_token_expiration_types_supported`. A family credential deadline does
not establish authorization expiry, so this option does not emit
`authorization_expires_in`.

### Live principal and session checks on refresh

Refresh credentials can outlive the login session and principal state that
created them. Configure `:build_refresh_principal` when a locked or deactivated
subject, terminated session, or removed tenant membership must stop the next
refresh immediately:

```elixir
config :my_app, AttestoPhoenix.Config,
  build_refresh_principal: &MyApp.OAuth.PrincipalStore.build_refresh_principal/2
```

The callback receives the authenticated client and a map containing
`:subject`, `:client_id`, persisted `:issuer`, effective `:scope`, effective
`:resource`, refresh `:family_id` and `:generation`, original `:acr` and
`:auth_time`, and the authorization-time `:session_id` when one was established.
Return the complete principal map to mint, or `{:error, :invalid_grant}` to
deny. A denial revokes the entire refresh family before Attesto Phoenix returns
a generic `invalid_grant`. The returned principal is used without a second
`:build_principal` lookup; protocol-owned claims and the authenticated
`client_id` are reconciled before minting. A family whose original
authorization established no session ID reports `session_id: nil`. Immediate
lost-response retries can invoke the hook again for the same family and
generation, so keep it side-effect-free or idempotent. Enable the hook on every
token-endpoint node before relying on it as policy.

Refresh families issued before Attesto Phoenix 3.4.1 have no persisted issuer
binding. Token rotation, introspection, and revocation fail closed for those
legacy families by default. Hosts with an asserted single-issuer Ecto store
can use the explicit [3.5 issuer migration](guides/upgrade_3_5.md#migrating-a-single-issuer-refresh-store);
other legacy families require reauthorization. Existing different issuer
bindings remain enforced when issuers share a refresh store.

Use the persisted subject, resource, and session ID to resolve the original
tenant or account in host storage. If tenant identity is absent from all three,
the token layer cannot reconstruct it later; encode tenant identity into a
stable subject/resource or retain the mapping under the session ID. The hook
runs after atomic credential rotation, because only the refresh core can safely
validate the client and sender bindings and expose the resulting context. No
access or successor refresh token is returned on denial.

This is an issuance-time check. Continue applying `:load_principal`, token
introspection, or equivalent resource policy to access tokens that were issued
before a later lock, deactivation, membership change, or session termination.
Host identity state and the refresh store cannot be made one transaction by the
library, so applications that require strict serialization must enforce a host
security epoch or coordinate both stores themselves.

### Browser applications

[RFC 10017](https://www.rfc-editor.org/rfc/rfc10017.html) recommends a backend
for frontend where the backend keeps OAuth tokens and authenticates as a
confidential client using Authorization Code with PKCE. Give its session cookie
`Secure` and `HttpOnly`, prefer `SameSite=Strict`, `Path=/`, and a `__Host-`
name without `Domain`. Protect cookie-authenticated application actions against
CSRF and restrict proxy destinations. For public browser clients, enforce PKCE,
exact registered redirects, and refresh rotation with inactivity expiry or a
fixed family limit. The host owns browser sessions and authorization screens.

### Authorization-grant identity

Set `:authorization_grant_id_claim` when a protected resource needs a stable
signed correlation handle for access tokens descended from one authorization
code:

```elixir
config :my_app, AttestoPhoenix.Config,
  authorization_grant_id_claim: "https://api.example.com/claims/oauth_grant_id"
```

The feature is disabled by default. When configured, Attesto Phoenix generates
a 128-bit authorization family ID (22 unpadded Base64URL characters), stores it
as the authorization code's `family_id`, and signs that exact value into the
initial and refreshed access tokens. The refresh token itself has an independent
internal family ID owned by Attesto 2.0; refresh rotation and lost-response
retry preserve the authorization claim while every access token receives a
fresh `jti`.

Within access tokens the library owns the value: host principal/code claims
cannot replace it, and other grant types strip the configured claim instead of
signing a fabricated or inherited value. That ownership is access-token
specific — `:build_id_token_claims` and `:build_userinfo_claims` are trusted
host callbacks whose output is not filtered, so a host that stamps the same
claim name into an ID Token or UserInfo response owns that value itself. An
authorization-code grant that does not issue a refresh token still receives the
access-token claim but creates no refresh row.

A code issued without a `family_id` — possible only when a host mints codes
itself rather than through the authorization endpoint — is permanently
ineligible. Neither its initial nor any refreshed access token carries the
claim, so claim presence never changes within one family. Redemption may still
create an internal refresh family. Refresh-token rotation continues normally,
and refresh-token reuse detection continues to revoke that family. When the
configured code store supports reuse tracking, authorization-code replay also
binds to the actual refresh family issued for that redemption, independently of
whether the configured authorization claim exists. The claim is a correlation
handle, not proof that a refresh family exists or remains active.
No migration is required because issuance reuses the existing `family_id`
fields. Use a private claim name under a namespace you control; do not use OIDC
`sid`, which identifies an OP browser session with a different lifecycle.

### Transactional authorization-code completion

Wrap the whole tail of an authorization-code redemption — principal
construction, host ID-token claim construction, access- and ID-token minting,
optional logout-session recording, access-token `jti` recording, optional
generation-0 refresh issuance, and code finalization — in one synchronous
callback, so a host can serialize it with its own database transaction:

This is an **initial authorization-code completion hook only**. Scope policy and
resource-indicator resolution have already completed before it runs. Refresh,
device-code, CIBA, pre-authorized-code, JWT-bearer, client-credentials, and
token-exchange grants all bypass it. It is not a per-request reauthorization
hook for a resource server or MCP server; enforce request-time policy where the
access token is used.

```elixir
config :my_app, AttestoPhoenix.Config,
  authorization_code_completion: &MyApp.Policy.complete/2
```

Keep the callback in an application module so the config file contains an
external capture rather than an anonymous closure:

```elixir
defmodule MyApp.Policy do
  def private_context(context) do
    %{"security_epoch" => epoch_for(context.subject)}
  end

  def complete(context, continuation) do
    MyApp.Repo.transaction(fn ->
      # Lock and revalidate the subject's authorization under the same
      # transaction the token issuance will commit in.
      case still_authorized?(context.subject, context.private_context) do
        true ->
          case continuation.() do
            {:ok, _response, _events} = ok -> ok
            {:error, _oauth_error} = error -> MyApp.Repo.rollback(error)
          end

        false ->
          error =
            AttestoPhoenix.OAuthError.new(
              :invalid_grant,
              "subject authorization is no longer valid"
            )

          MyApp.Repo.rollback({:error, error})
      end
    end)
    |> case do
      {:ok, result} -> result
      {:error, {:error, _} = failure} -> failure
      {:error, reason} -> {:error, reason}
    end
  end
end
```

`context` carries only the authenticated `:client_id`, the grant `:subject`,
its `:family_id`, and the host's `:private_context` — never the authorization
code or a minted token secret. This `:family_id` is the original authorization
grant provenance identifier (and the value exposed by
`:authorization_grant_id_claim`, when configured), not the independently
generated refresh-rotation family identifier.

> #### One transaction means one Repo {: .warning}
>
> Rollback covers only stores that use the **same Ecto Repo and enclosing
> transaction** as the callback. Set the `:repo` key of the request-local
> `AttestoPhoenix.Config` to the Repo used by the callback. The package-level
> `config :attesto_phoenix, :repo` setting is only a legacy fallback when no
> `:otp_app` pointer exists. A custom store that uses another Repo, opens and
> commits its own transaction, or writes to an external service is outside this
> rollback boundary; its writes will not be undone with the host transaction.

The continuation is bound to the callback's process and permits exactly one
invocation; a second, cross-process, or escaped call is refused before anything
is minted or persisted. The callback must return the first invocation's result
unchanged. This is enforced by a private atomic gate plus a digest/outcome
provenance marker — no token string is retained in the process dictionary. A
callback that never invokes the continuation cannot pass off a fabricated
`{:ok, response, events}` as a token set. The `{:ok, _}` wrapper
`Repo.transaction/1` puts around a committed return is unwrapped rather than
refused, because that commit already carried the mint, refresh insert, and
finalization.

The continuation closure captures completion state, including the plaintext
authorization code. Trusted host code MUST NOT inspect or dump the function's
environment.

A success wrapper around a failed continuation result is also unwrapped so the
wire error is preserved, but it emits a static warning: unless the callback
rolled the transaction back, earlier continuation writes may have committed.

If the continuation raises, throws, or exits before returning and the callback
catches that termination, AttestoPhoenix accepts an OAuth error response but
emits a static warning that partial writes may have occurred. A success returned
in place of the missing continuation result is refused.

Only that single transaction wrapper is accepted. Nested transactions produce
additional `{:ok, ...}` layers, and `Ecto.Multi` returns a result map; both are
refused unless the callback unwraps them and returns the continuation's exact
result.

The callback is trusted host code running in the same process. The private
process entry is a correctness guard against accidental interference (including
broad mailbox receives) and contract mistakes, not a sandbox against a hostile
callback that deliberately inspects or mutates its own process dictionary.

> #### Roll back, do not commit-then-refuse {: .warning}
>
> If the continuation succeeds and your callback then returns an error, raises,
> throws, or exits, the library cannot see whether the enclosing transaction
> rolled back or an earlier transaction committed. If it committed, the code is
> finalized while the client got a failure. A retry is then scored as reuse and
> can revoke that response's access token and the refresh-token family descended
> from that redemption, forcing a new authorization flow; unrelated
> authorization grants are not revoked. Roll the transaction back instead. An
> error return is honoured. An exception, throw, or exit is logged with a
> static, secret-free warning and then re-raised with its original stacktrace.
> Both logs name the finalized-code/retry hazard without logging the callback
> reason or context.

If the continuation succeeds and the host transaction rolls back, the callback
MUST return an error and MUST NOT return the captured success result. The library
cannot distinguish a rollback from a commit after the callback returns; a
returned success would serve a response whose writes were rolled back.

The authorization code is atomically claimed before the callback runs. A host
refusal, malformed private context, missing callback for a context-bearing code,
or callback failure before the continuation succeeds therefore leaves it spent
but unfinalized: `state` is `:claimed`, and no
refresh family is recorded. The Ecto store retains that claimed row for a
five-minute finalization window so the sweeper cannot erase it while token
issuance is still running. After successful refresh issuance, the replay marker
is retained while the refresh-token table contains an unexpired member of that
family. The correlated check also gives legacy markers with no recorded family
deadline a finite cleanup boundary after the family ends. A failure after
successful continuation has the commit-dependent hazard described above.

#### Host-private authorization state

`:authorization_code_private_context` lets the host attach trusted state at the
authorization endpoint and read it back at completion:

```elixir
config :my_app, AttestoPhoenix.Config,
  authorization_code_private_context: &MyApp.Policy.private_context/1,
  authorization_code_completion: &MyApp.Policy.complete/2
```

The issuance callback sees exactly the authorized `:client_id`, `:subject`, and
the freshly generated authorization-grant provenance `:family_id` — not the
separate refresh-rotation family identifier, and no request parameters or token
secrets. Its return value must be a portable JSON object (string keys at every
level, JSON-safe values) of at most 4 KiB encoded; anything else refuses the
request with `server_error` rather than issuing a code whose completion policy
could never run.

> #### Plaintext state, not encryption {: .warning}
>
> Private context is persisted as **plaintext JSONB** in the authorization
> row's existing `claims` column. Ecto redaction hides it from ordinary struct
> and changeset inspection, and the bundled store sanitizes failed-insert
> exceptions; application query suppression reduces further accidental
> disclosure. Direct Ecto callers and custom stores must provide equivalent
> exception handling. A host's own exception or crash formatter may render the
> callback arguments, including this map. None of these controls encrypts the
> value or hides it from the database. Store only non-secret identifiers and
> policy versions such as a subject ID or security epoch. Never place passwords,
> API keys, bearer tokens, private keys, or other credentials in this map.

The value rides with the code inside the canonical grant `claims` under a
reserved namespaced key, because `Attesto.AuthorizationCode` admits no sibling
key beside its nine canonical ones. It is lifted off the grant before principal
construction, so it never reaches an access token, ID Token, refresh token, or
token-exchange input, and it is never surfaced as an OIDC claim. **This feature
adds no column migration** — the existing `claims` column carries it. Existing
installations must still follow any independent database upgrade in the
release notes.

The reserved key belongs to the bundled authorization endpoint. A custom
authorization-code issuer or reconstruction path that accepts request-derived
claims MUST reject `AttestoPhoenix.AuthorizationCodePrivateContext.claims_key/0`
in those claims; `reserved?/1` is provided for that check. Exceptions from the
private-context callback propagate. When the request came through PAR, its
`request_uri` may already have been claimed before this callback runs, as with
other host callbacks.

Configure the two options together. `:authorization_code_private_context`
without `:authorization_code_completion` is refused at boot, since it would
persist state nothing ever reads.

The reverse skew fails closed at redemption: a code that carries private context
is refused with the generic `invalid_request` unable-to-issue-token response
when this node has no `:authorization_code_completion` callback configured, so a
node that lost the callback cannot issue tokens with the host's policy silently
skipped. That is the *config-skew* failure mode. The **version-skew** hazard is
unchanged and is not handled by the library: an AttestoPhoenix node running a
release without this feature has no such refusal branch at all, so it will
redeem a code carrying private context and complete normally. Deploy every
token-endpoint node before enabling the hook.

A persisted reserved value that is missing, malformed, or no longer portable is
an invalid authorization grant and returns `invalid_grant`. That differs
intentionally from the missing-callback configuration fault above, which uses a
generic `invalid_request` response to avoid prompting a client to restart the
grant.

### Resource indicators (RFC 8707)

When one authorization server fronts more than one protected resource (say an
admin API and an end-user API, or several MCP endpoints), a single fixed `aud`
cannot separate a token meant for one from a token meant for another — only
scope would, and scope is application policy, not a cryptographic boundary.
RFC 8707 fixes that: a client names the resource it wants with a `resource`
parameter, and the AS mints the token's `aud` to that identifier, so a token
issued for resource A is structurally invalid at sibling resource B.

It works across every grant. A client sends `resource` on the authorization
request (bound to the code) or the token request (`client_credentials`, token
exchange, jwt-bearer); the token endpoint mints `aud` from it, refresh carries
and may narrow it (subset-only), and token exchange cannot widen `aud` beyond
the subject token's or outlive it. Exchanged access tokens identify the
authenticated exchanging client and carry an RFC 8693 `act` delegation chain.
One or more resources are allowed (a multi-resource grant
mints a JWT `aud` array). A requested resource the server does not serve is
rejected with `invalid_target`.

`resource_indicators[:allowed_resources]` lists the resource identifiers this
server is willing to mint for (besides its own `:audience`, always served);
`:allowed_resources_for` is an optional `(client -> [uri])` callback for
per-client scoping. With neither set and no `resource` requested, issuance keeps
the single configured `:audience` — so single-resource deployments need no
change.

Some clients never send `resource` (Microsoft Copilot Studio's MCP connector,
for one), so their tokens carry `:audience` and a resource server that requires
its own identifier in `aud` rejects them. `:default_resources_for` is an
optional `(client, scope -> [uri])` callback that chooses the resources for a
request naming none. It runs at the authorization endpoint (direct, pushed, and
resumed requests), device authorization, and CIBA, and receives the effective
scope after the `:authorize_scope` default for an omitted scope. Its result is
checked exactly like a requested `resource`, so it cannot widen what a client
may target, and `[]` keeps the `:audience` default:

```elixir
def default_resources(_client, scope) do
  # One MCP endpoint per scope family; ambiguous scope keeps the default audience.
  case scope |> Enum.map(&MyApp.MCP.endpoint_for_scope/1) |> Enum.reject(&is_nil/1) |> Enum.uniq() do
    [uri] -> [uri]
    _none_or_several -> []
  end
end
```

This is the issuer half of the RFC 9728 ↔ RFC 8707 chain: a resource
advertises its identifier via protected-resource metadata, the client echoes it
as `resource`, the AS mints that `aud`, and the resource server validates it.
See [`attesto_mcp_server`](https://hex.pm/packages/attesto_mcp_server) for the
complete MCP integration or [`attesto_mcp`](https://hex.pm/packages/attesto_mcp)
for only the lower-level resource boundary.

### Native apps (RFC 8252)

[RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252) (BCP 212) profiles
OAuth for applications installed on the end user's own device. Most of it binds
the *client*; the authorization server's obligations are narrow, and they are
all keyed on one host-supplied fact — a `:client_native?` callback saying this
client is an installed app:

```elixir
config :my_app, AttestoPhoenix.Config,
  client_native?: {MyApp.OAuth, :client_native?}   # (client -> boolean), default false
```

That callback is the whole decision. A client it returns `true` for gets the
RFC 8252 profile; everything else is untouched, and a deployment that never
wires it has no native clients and so behaves exactly as before.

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

> **Three things to know before marking a client native.**
>
> 1. Where no `:client_public?` callback is configured at all, a native client
>    counts as public — so marking it native both refuses its secret and admits
>    it on `none` + PKCE.
> 2. A native public client uses its registered `none` authentication method at
>    PAR and supplies its `client_id`. PAR still requires PKCE and exact redirect
>    URI validation, and confidential clients must use their registered method.
> 3. §7.3 is the only rule here that *widens* a check, and exact redirect-URI
>    matching is assumed by the OpenID Connect and FAPI profiles. A deployment
>    certifying against those normally has no native clients, so the answer is
>    simply not to mark any — but `native_apps: [loopback_redirect: false]`
>    forbids the exception server-wide if you need a hard switch.

Two compatibility/posture rules are genuinely opt-in, because unlike the three
above they apply server-wide rather than expressing a per-client fact:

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

### URL client metadata for native clients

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

### Host policy modules

The preferred install surface groups host-owned callbacks by concern:

- **client registry** -> `:client_store`
  (`load_client`, `verify_client_secret`, `verify_dummy_client_secret`, `client_auth_method`, `client_grant_types`,
  `client_jwks`, client metadata)
- **principals** -> `:principal_store`
  (`load_principal`, `build_principal`, `build_refresh_principal`, principal kinds)
- **scope policy** -> `:scope_policy`
  (`authorize_scope`, supported scopes)
- **login / consent** -> `:consent_policy`
  (`authenticate_resource_owner`, `consent`)
- **claims** -> `:claims_provider`
  (`build_userinfo_claims/3`, `build_id_token_claims/4`)
- **audit / telemetry** -> `:event_sink` (`on_event`)
- **dynamic registration** -> `:registration` (only with registration)

Flat callback keys such as `:load_client`, `:verify_client_secret`, `:client_auth_method`,
`:client_jwks`, `:load_principal`, and `:authorize_scope` are still accepted and
take precedence when present. Use them for small installs or targeted overrides;
use behaviour modules for production wiring.

From 3.4.1, each presented authentication method must match the client's
registered `token_endpoint_auth_method`. Hosts with confidential clients must expose that
trusted value with `ClientStore.client_auth_method/1` or the flat
`:client_auth_method` callback. Missing or invalid method data fails closed;
Basic and POST are distinct methods.

Version 3.4.1 also binds refresh families to the configured issuer, requires raw
request-body preservation for duplicate-parameter detection, and changes the
default consent behavior for public clients. Existing unbound refresh families
require reauthorization under the default policy. Read the
[3.4.1 security upgrade guide](guides/upgrade_3_4_1_security.md) and
[3.5 migration policies](guides/upgrade_3_5.md) before deploying. Version 3.5 adds
an explicit single-issuer rolling migration, registration profiles, missing
body-reader diagnostics, and registered-method observation options; it retains
strict issuer and authentication defaults.

### Dynamic registration security contract

The bundled RFC 7591 endpoint is disabled by default and accepts unauthenticated
requests when enabled. Put deployment admission controls such as an initial
access token, rate limits, or an allowlist in the host pipeline before the
controller.

Since 4.3 a registration may request only the grants in which a resource owner
approves the client: `authorization_code`, `refresh_token`, and the RFC 8628
device grant, each only if it is in `:grant_types_supported`. `client_credentials`, JWT-bearer, token exchange, and
CIBA mint tokens with no resource owner approving the client, so a host that
wants registrants to have them lists them in `:registration_grant_types`, and
does so only behind an admission control:

```elixir
registration_grant_types: ["authorization_code", "refresh_token", "client_credentials"]
```

From 6.0, enabling registration with the `authorization_code` grant requires a
`:consent` callback, and the token endpoint refuses `client_credentials`, token
exchange and JWT bearer to a client whose `:client_grant_types` list does not
name them. Persist the `grant_types` handed to `:register_client` and return
them from `ClientStore.client_grant_types/1`. See the
[6.0 upgrade guide](guides/upgrade_6_0.md).

Registration validation does not make client metadata trusted. Display values
such as `client_name`, `software_id`, `software_version`, and `contacts` are
bounded and checked for valid UTF-8 and control characters, but markup is
preserved. HTML-escape each value for its output context in consent,
administration, and audit interfaces; never mark a registered value as safe
HTML. Unknown members are discarded rather than passed to the client store.
The `software_statement` member is passed through as an opaque value and gains
no trust from registration; a host that relies on it must verify its signature,
issuer, claims, and policy in `register_client/1`.

An accepted `jwks_uri` has only passed bounded absolute-HTTPS URI validation.
The registration action does not fetch it. If `ClientStore.client_jwks/1` (or
the flat `:client_jwks` callback) resolves the URI later, the host owns that
outbound security boundary: reject redirects, check every DNS result and the
connected address against the deployment's network policy, pin the approved
address for the connection, and bound response bytes, time, and media type.
The SSRF-guarded Client ID Metadata Document fetcher is not automatically used
for an ordinary registered client.

The bundled endpoint applies an HTTPS-only profile to
`backchannel_logout_uri`, `frontchannel_logout_uri`, and every
`post_logout_redirect_uris` entry. This is stricter than the OpenID logout
specifications, which permit HTTP for a confidential client when the provider
allows it, and RP-Initiated Logout also permits alternate native-app schemes.
Clients using either compatibility option must migrate their registered logout
callbacks to HTTPS before using this endpoint. Front-channel logout also
requires the same scheme, host, and effective port as a registered redirect
URI.

Other deployment callbacks remain flat because they are endpoint mechanics, not
domain policy: `:send_error`, `:www_authenticate`, `:no_store`, `:cert_der`,
`:require_https`, and `:trusted_proxies`.

## Mounting the routes

Use the router macro to mount the server endpoints under a scope you choose:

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

The POST token, introspection, revocation, and PAR endpoints reject every
non-empty query string. Put all protocol parameters in the request body and do
not append tracing, tenant, or routing parameters to those endpoint URLs.

The macro's `:prefix` is the path before its fixed `/oauth/*` tails. For the
usual `/mcp/oauth/*` mount, use `attesto_routes(prefix: "/mcp", ...)` and set
`oauth_path_prefix: "/mcp/oauth"`. Per-endpoint path overrides are supported
for hosts that manually mount the corresponding route; they do not add or move
routes in the bundled macro, so a custom advertised path must have a matching
host route.

The installer writes this pipeline and repairs route output from older
installer releases that mounted `attesto_routes/1` without it. Add any shared
transport-only plugs to the same pipeline; use `:route_pipelines` for browser
session or content-negotiation differences.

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
- `DELETE /oauth/register/:client_id` (RFC 7592, with registration)
- `GET  /oauth/userinfo` (omitted with `userinfo: false`)
- `POST /oauth/userinfo` (omitted with `userinfo: false`)
- `POST /oauth/bc-authorize` (CIBA, only with `attesto_routes(ciba: true)`)
- `POST /oauth/device_authorization` (RFC 8628, only with `device: true`)
- `GET  /oauth/device_verification` and `POST /oauth/device_verification` (device user-code entry, with `device: true`)
- `GET  /oauth/end_session` and `POST /oauth/end_session` (RP-Initiated Logout, only with `logout: true`)
- `GET  /oauth/check_session` (Session Management `check_session_iframe`, only with `session_management: true`)

Discovery and JWKS are public. The token, PAR, and revocation endpoints resolve
clients through `:load_client`, enforce each client's registered method through
`:client_auth_method`, and verify secrets through `:verify_client_secret` when
that method uses one. Registered public clients use `none` and identify
themselves with `client_id`; confidential clients must present their registered
method. The endpoints also accept `private_key_jwt` when `:client_jwks` is wired,
and RFC 8705 `tls_client_auth` / `self_signed_tls_client_auth` when
`:client_mtls_metadata` is wired and the method is included in
`:token_endpoint_auth_methods_supported` (the self-signed method also uses
`:client_jwks`). That callback returns `nil` only for a client without an mTLS
authentication registration; lookup errors and malformed results fail client
authentication closed. A forwarded certificate is read only through
`:forwarded_cert_der` from an adapter-reported immediate socket peer in
`:trusted_proxies`; public requests cannot make an XFCC-style header
authoritative, even if middleware rewrites `conn.remote_ip` from a forwarded
header. Standard scheme/host/port rewrites are likewise ignored for an
untrusted socket peer when deriving HTTPS. For a trusted proxy, Attesto reads
the right-most scheme, host, and port token supplied by the nearest trusted
hop. DPoP `htu` for the bundled token, PAR, and device authorization
endpoints comes from their configured public URL, or from an exact configured
RFC 8705 mTLS endpoint alias when the request arrives on that alias, so an
arbitrary request `Host` cannot redefine it. Protected resources, including
the bundled UserInfo and credential endpoints, take it from `:resource_origin`
(see "DPoP target URI" under "Protecting resources"). The
deprecated `:cert_der` callback is subject to the same gate so
older header-based deployments fail closed until they configure their proxy
allowlist and migrate. PKI authentication
also requires `:client_certificate_chain_validated?` to return `true`. The TLS
terminator must delete any client-supplied certificate header and replace it
only from a successful client-certificate handshake; the application listener
should be network-isolated so only the configured trusted terminators can
reach it. TLS passthrough/direct peer certificates avoid this header boundary
and are preferred when the deployment permits them. The
token endpoint supports authorization-code, refresh-token, client-credentials,
OAuth token-exchange, and JWT-assertion (`jwt-bearer`) grants. The PAR endpoint
applies the token endpoint's client-authentication rules, then stores the
authorization request behind a one-time `request_uri`. Public-client requests
remain subject to PKCE, redirect URI, and stored-request binding checks.

RSA client assertions require a modulus of at least 2048 bits under every
algorithm policy (RFC 7518 §3.3). When `:client_auth_signing_algs` is omitted,
client assertions use Attesto's FAPI allowlist. Under FAPI, legacy `EdDSA`
requires an Ed25519 key.
The default discovery metadata includes both legacy `EdDSA` and RFC 9864's
exact `Ed25519` identifier. Supplying an explicit algorithm list selects a
non-FAPI policy for compatibility; pair a narrowed FAPI list with
`client_auth_enforce_fapi_alg_policy: true` as in the example above. An
enforced list must be a subset of `Attesto.SigningAlg.fapi_algs/0`; invalid or
incoherent lists fail when the server configuration is built rather than being
advertised and rejected only at request time.

`:client_assertion_audiences` controls accepted `private_key_jwt` audiences
at the token and backchannel authentication endpoints. Since 4.3 it defaults
to the issuer identifier alone (RFC 10070 §4, which updates RFC 7523), the
value PAR, introspection, device authorization and revocation already
required. The token endpoint URL is no longer accepted by
default: it is the value the 2025 audience-injection attack (CVE-2025-27370,
CVE-2025-27371) relies on, where a malicious authorization server republishes
this server's token endpoint as its own and replays the assertion a shared-key
client signs for it. A deployment whose clients still send an endpoint URL, or
a FAPI-CIBA test plan that does, can list it explicitly as a temporary,
nonconforming compatibility mode:

```elixir
client_assertion_audiences: fn config ->
  [
    config.issuer,
    AttestoPhoenix.Config.token_endpoint_url(config),
    AttestoPhoenix.Config.backchannel_authentication_endpoint_url(config)
  ]
end
```

Successful assertions with a non-issuer audience emit
`[:attesto_phoenix, :client_authentication, :legacy_assertion_audience]` with
neutral method metadata so a host can measure migration progress and remove
the extra values. RFC 10070 requires the authorization-server issuer as the
sole audience for JWT client authentication. The option
stays, off by default, because CIBA Core §7.1 requires an OP to accept its
token and backchannel authentication endpoint URLs and FAPI-CIBA certification
exercises that.

Token introspection releases an active response only to a caller entitled to
the token. Since 4.3, without `:introspection_authorize`, that is the client
the token was issued to or a client named in the token's `aud`; every other
authenticated caller gets `{"active": false}` (RFC 7662 §2.2). A protected
resource that introspects tokens audienced to a resource identifier other than
its `client_id` needs a policy that maps the caller to the resources it serves:

```elixir
introspection_authorize: fn caller_client_id, response ->
  audiences = List.wrap(response["aud"])
  Enum.any?(MyApp.Resources.served_by(caller_client_id), &(&1 in audiences))
end
```

When `:request_object_policy` is configured, signed request objects are verified
at PAR submission and re-verified at `/authorize`; verified request-object
parameters are authoritative over unsigned request body/query values. Set
`Attesto.RequestObject.Policy.fapi_message_signing/0` to enforce the FAPI 2.0
Message Signing JAR profile. RSA request-object signatures require a modulus of
at least 2048 bits under every policy. An explicit `accepted_algs` list selects
a non-FAPI policy unless `enforce_fapi_alg_policy` is `true`. The named FAPI
policy sets it to `true`, so narrowing its `accepted_algs` list retains FAPI's
algorithm and Edwards-curve restrictions.

The authorization endpoint also emits JARM responses when the validated request
uses `response_mode=jwt`, `query.jwt`, `fragment.jwt`, or `form_post.jwt`.
Discovery advertises the supported response modes and the server signing
algorithms used for authorization response JWTs.

The route plumbing is profile-neutral. A permissive standards-compliant OAuth
deployment can admit PKCE-bound public clients and select its supported grants.
A FAPI 2.0 Security Profile deployment coordinates policy settings and
callbacks that require PAR, PKCE, asymmetric confidential-client
authentication, sender-constrained access tokens, and the applicable algorithm
constraints. The optional Message Signing profile adds signed request-object
enforcement and JARM; `Attesto.RequestObject.Policy.fapi_message_signing/0`
provides the request-object policy for that profile. These are coordinated
settings rather than a single profile switch, and they use the same token,
authorization, PAR, discovery, DPoP, and mTLS implementations.

### OpenID for Verifiable Credentials (OID4VC / EU wallet)

`attesto_phoenix` mounts the HTTP surface for the OpenID4VCI **issuer** and
OpenID4VP **verifier** roles behind an EUDI-wallet-facing service, supporting the
[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
profile. The protocol logic and cryptography live in
[`attesto`](https://hexdocs.pm/attesto) (SD-JWT VC + mdoc + jwt_vc_json
issue/verify, DCQL, Token Status List, SIOPv2, OpenID Federation); these routes
wire it to Phoenix. All paths derive from configurable `Config` tails (nothing
hardcoded) and mount only behind their feature flag:

```elixir
attesto_routes(
  credential_issuance: true,   # OID4VCI issuer
  presentation: true,          # OID4VP verifier
  status_list: true,           # Token Status List revocation
  federation: true             # OpenID Federation entity configuration
)
```

**`credential_issuance: true`** mounts the OID4VCI issuer endpoints:

- `GET  /.well-known/openid-credential-issuer` — Credential Issuer Metadata.
- `POST /oauth/nonce` — the `c_nonce` endpoint (public, OID4VCI §7).
- `POST /oauth/credential` — the credential endpoint. Access-token protected;
  checks the token's bound `credential_configuration_ids`, verifies the holder
  key proof(s) (with `c_nonce` freshness), and issues a credential — **SD-JWT VC,
  ISO mdoc (`mso_mdoc`), or `jwt_vc_json`**, dispatched by the credential
  configuration's `format` — bound to the holder key. Batch `proofs` supported.
  Issuance runs through the host `:build_credential` callback.
- `GET  /oauth/credential_offer/:id` — by-reference credential offer retrieval
  (the `credential_offer_uri` a wallet dereferences).
- `POST /oauth/deferred_credential` — deferred issuance (OID4VCI §9);
  token-protected, driven by the `:build_deferred_credential` callback, which
  returns `issuance_pending` until the credential is ready. Once ready, the
  callback returns `%{credential_configuration_id: id, holder_jwk: public_jwk,
  credential: credential_result}`. The host must persist `id` and the verified
  holder public key with the transaction when the original Credential request
  is deferred. The library validates that state and issues an SD-JWT VC, JWT VC,
  or mdoc through the same holder-binding path as immediate issuance. Legacy
  callback results containing only credential claims are rejected.
- Grants on `POST /oauth/token`: the **pre-authorized_code** grant is added
  automatically when a `:pre_authorized_code_store` is configured and
  `:grant_types_supported` is `nil`; an explicit catalog must include
  `urn:ietf:params:oauth:grant-type:pre-authorized_code`. The ordinary
  **authorization_code** flow issues credentials when the request carries
  `openid_credential` `authorization_details`.

A request that names a credential configuration in `authorization_details` is
checked against your scope policies for that configuration's own `scope`: a
host `:authorize_scope` (or `:scope_policy`) and `:authorize_subject_scope` are
each called with that single scope, and a refusal is answered with
`invalid_authorization_details`. The client's policy is asked again at the token
endpoint. A configuration without a `scope`, such as one meant only for
issuer-initiated offers, has no policy to ask, so your `:consent` callback
decides: read `request.authorization_details` there and deny what the client may
not have. These requests always require a `:consent` callback, for confidential
clients too.

Refresh retains the credential permissions granted by the issuer. Scope-based
permissions follow the scope of each refreshed access token; explicit
`authorization_details` permissions remain separate. A refresh request can
select a subset of its granted scope and credential configurations for that
access token, and requests for additional configurations are rejected before
rotation. The rotated refresh token keeps the full grant, so a later refresh
can obtain the full scope and every granted configuration again. Internal
permission provenance stays in grant storage.

Requires: `:build_credential`, `:credential_configurations_supported`, a
`:pre_authorized_code_store` and `:c_nonce_store`, the `:credential_offer_store`
(for by-reference offers), and the `:keystore` (issuer signing key).

For `mso_mdoc`, the result from `:build_credential` or
`:build_deferred_credential` must include an integer `:valid_until` strictly
after `:valid_from`. A missing value is rejected rather than producing an mdoc
that expires at issuance.

A wallet may also authenticate to the token endpoint with a **Client Attestation
JWT + PoP** (`attest_jwt_client_auth`, the `OAuth-Client-Attestation` /
`-PoP` headers) when `:trusted_wallet_provider_jwks` is configured — advertised
in `token_endpoint_auth_methods_supported`.

**`presentation: true`** mounts the OID4VP verifier endpoints:

- `GET  /oauth/presentation_request/:id` — serves the signed request object
  (`application/oauth-authz-req+jwt`) for redirects, or a JSON `protocol` / `data`
  descriptor for a DC API session.
- `POST /oauth/presentation_response` — the `direct_post` (and encrypted
  `direct_post.jwt`) response endpoint; verifies the `vp_token` against the
  session's bound nonce/audience (single-use, uniform error). SD-JWT VC and
  mdoc presentations both verify.
- `POST /oauth/presentation_response/:id` — accepts the encrypted DC API response
  posted by the page and returns a single-use `response_code`.

The host drives it through `AttestoPhoenix.Verifier`: `create_presentation_request/2`
builds + signs the request object (optionally with an `x509_san_dns` client-id +
`x5c`), and `presentation_result/2` polls the verified claims. Requires a
`:presentation_session_store`, `:verifier_client_id` (or the x509 config), and
the `:keystore`. Request-object signatures keep using that main keystore and
derive their `alg` from its configured key. Encrypted responses use a fresh
P-256 recipient key stored with each session; request signing is independent
of response encryption.

To trust credential issuers through X.509, add these options to the host's
`AttestoPhoenix.Config`:

```elixir
verifier_trusted_certificates: [File.read!("priv/issuer-root.der")],
verifier_certificate_trust: {MyApp.IssuerPolicy, :allow_chain}, # optional
verifier_haip: true # default
```

`:verifier_trusted_certificates` is a non-empty list of DER certificates;
PEM is not accepted, matching `:verifier_x5c`. Malformed anchors, callbacks,
and non-boolean HAIP values are rejected at boot. Every certificate in the
selected path, including the anchor, must use a supported key and signature
and contain each extension OID at most once. RSA keys require at least 2048
bits. A leaf with `cA` set to `TRUE` is eligible only as the selected anchor
(RFC 5280). See `Attesto.X509.verify/2` for the supported keys and signatures.
The optional policy accepts the validated leaf-first DER chain and returns `:ok` or
`{:error, reason}`. Functions, `{module, function}`, and
`{module, function, extra_args}` are supported. The policy is passed at
verification time and is never stored in a presentation session.

With anchors configured, omit `:issuer_trust` when calling
`Verifier.create_presentation_request/2`. The session stores
`{:trusted_certificates, anchors}`. Core 2.17.0 validates SD-JWT VC `x5c`
chains and binds the leaf to `iss` using its SAN policy; mdoc issuerAuth
`x5chain` is validated with purpose `:mdoc_issuer`. The policy can further
restrict a valid chain but cannot make an invalid chain trusted. Certificate
failures return the existing uniform `invalid_request` response, leave the
session pending, and never retry with issuer keys.

`:verifier_haip` is forwarded as `:haip` and defaults to `true`: self-signed
leaves and chains containing the trust anchor are refused (HAIP 1.0 §6.1.1).
Setting it to `false` retains path validation (RFC 5280 §6), issuer binding,
and the host policy.

Without anchors, existing per-request `:issuer_trust` continues to accept
`{:issuer_jwks, keys}` or `{:resolve_issuer, callback}`. Hosts may also set
`:verifier_issuer_trust` as a default using either tuple; configured resolvers
support the same callback forms as the certificate policy. Setting that
default together with anchors is rejected at boot. Supplying per-request
issuer trust when anchors are configured returns
`{:error, :conflicting_issuer_trust}` before creating a session.

The verifier's own `:verifier_x5c` chain identifies the **request signer** to
the wallet. It is separate from **issuer trust anchors** and does not grant
trust to credentials signed by that certificate or its issuer.

#### Digital Credentials API presentations

Add a trusted page origin to the host's existing configuration:

```elixir
verifier_dc_api_origin: "https://verifier.example",
presentation_response_mode: "dc_api.jwt",
verifier_accepted_algs: ["ES256", "ES384", "ES512"] # optional issuer policy
```

`presentation_response_mode` still defaults to `"direct_post"`. A host can
instead select `response_mode: "dc_api.jwt"` on an individual
`Verifier.create_presentation_request/2` call. The origin must already be
configured in either case. HAIP requires `dc_api.jwt`, and the W3C Working
Draft specifies the corresponding request and response validation rules.
[HAIP 1.0 §5.2](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5.2),
[W3C Digital Credentials API Working Draft §6.5](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#validate-request-data),
[§6.6](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#validate-response-data).

Signed requests keep the host's verifier identity and signing key. For HAIP's
`x509_hash` identity ([§5](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5)),
configure `verifier_client_id_scheme: "x509_hash"` and the verifier's leaf-first
DER `verifier_x5c` chain matching that key.

Set `:verifier_dc_api_origin` to the origin of the document that calls
`navigator.credentials.get`. For a cross-origin iframe, use the embedded
document's origin. The origin is validated at boot as an exact HTTPS origin,
including a non-default port if needed. Paths, trailing slashes, credentials,
queries, fragments, and explicit port 443 are refused. Never construct this
setting from `Origin`, `Host`, forwarded headers, parameters, or wallet data.
For multiple page origins, use one separately validated Config per origin,
chosen by trusted host configuration. Each session binds to one origin.
[W3C Digital Credentials API Working Draft, document origin](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#dfn-document-origin).

[OpenID4VP 1.0 §A.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.2)
defines signed-request `expected_origins` as “A non-empty array of strings”.
The signed request contains the configured origin in that array, records
`response_mode: dc_api.jwt`, and omits `state` and `response_uri`. The stored
request records the session's flow; response parameters cannot change it.
DC API responses use the origin audience (“prefixed with `origin:`” in
[§A.4](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.4)).
Phoenix passes the unprefixed stored origin as core `:dc_api_origin` for mdoc
[§B.2.6.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-b.2.6.2).

Create a session with the configured issuer trust:

```elixir
query = Attesto.PresentationRequest.dcql_query(%{
  credentials: [%{
    id: "identity",
    format: "mso_mdoc",
    meta: %{doctype_value: "org.iso.18013.5.1.mDL"}
  }]
})

{:ok, presentation} = AttestoPhoenix.Verifier.create_presentation_request(config, %{
  dcql_query: query,
  expected_query_ids: ["identity"],
  response_mode: "dc_api.jwt"
})
```

Persist `presentation.id` in the initiating browser session. Send the page
`presentation.dc_api_request` and `presentation.response_uri`. The former is
`%{"protocol" => "openid4vp-v1-signed", "data" => %{"request" => signed_jwt}}`,
using [§A.1 and §A.3.2.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.3.2.1).
The page can also GET `presentation.request_uri` to retrieve that descriptor.
The returned `response_uri` is a local submission URL, not a request claim
sent to the wallet.

The page invokes the API from a user action. In this example, `presentation`
is the JSON returned by the host's creation action and `csrfToken` comes from
its browser session:

```javascript
button.addEventListener("click", async () => {
  try {
    const credential = await navigator.credentials.get({
      digital: { requests: [presentation.dc_api_request] }
    });
    if (!credential || credential.data.error) {
      showPresentationError();
      return;
    }
    const response = await fetch(presentation.response_uri, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken
      },
      body: JSON.stringify(credential.data)
    });
    if (!response.ok) throw new Error("Presentation verification failed");
    const { response_code } = await response.json();
    await completePresentation(response_code); // host's browser completion action
  } catch {
    showPresentationError(); // includes cancellation or unavailable platform support
  }
});
```

The browser call follows [W3C Digital Credentials §2.3](https://www.w3.org/TR/2026/WD-digital-credentials-20261105/#requesting-a-digital-credential).
The wallet returns its response to the page through `DigitalCredential.data`;
for this mode the object contains `response`, a compact JWE. Post that data
object, not the whole credential. No wallet redirect or wallet-provided
`state` is required. Phoenix checks the URL's session id against the JWE `kid`,
uses the existing `direct_post.jwt` decryption and envelope checks, and rejects
submissions to the wrong flow's endpoint.

The host must bind creation, submission, and result consumption to the same
browser session and protect its browser actions against CSRF. The macro does
not install browser-session or CSRF plugs; the header in the example requires
host enforcement. A host controller can check its stored presentation id and
call `Verifier.complete_dc_api_response(config, id, credential_data)` directly,
then consume the returned code with `Verifier.presentation_result/2`. The
built-in POST controller returns `%{"response_code" => code}`; its result is
available once through the same API. Invalid submissions leave the session
pending; successful submissions complete atomically.

`:verifier_accepted_algs` is forwarded as core `:accepted_algs`. With this
setting omitted (`nil`), mdoc issuers remain ES256-only and SD-JWT keeps its
existing policy. An explicit list controls credential issuer signatures in
both flows; `[]` rejects every issuer algorithm. ES384 requires P-384 and
ES512 requires P-521. The request advertises the configured mdoc COSE values
(-7, -35, -36). SD-JWT retains core's FAPI policy; device authentication stays
ES256. [HAIP 1.0 §7](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-7)
requires ES256 support “at a minimum” and permits additional ecosystem suites.
This flow support does not claim complete HAIP or ISO reader conformance.

**`status_list: true`** mounts `GET /oauth/statuslist/:id`, serving a signed
`statuslist+jwt` built from the `:status_list_store` — the revocation target
referenced by issued credentials.

**`federation: true`** mounts `GET /.well-known/openid-federation`, serving the
signed OpenID Federation **Entity Configuration**
(`application/entity-statement+jwt`) built from `:federation_authority_hints` and
`:federation_entity_metadata` — the trust-chain anchor a federation resolver
starts from.

### Backchannel authentication (CIBA)

For **decoupled authentication** — where the device consuming the API is not the
device the user approves on, such as a call-center agent's console, a POS
terminal, or an AI agent acting on a user's behalf — mount CIBA with
`attesto_routes(ciba: true)` and enable it in `AttestoPhoenix.Config`
(`ciba: [enabled: true]`). With an explicit `grant_types_supported` list, also
include `urn:openid:params:grant-type:ciba`; only an unset catalog adds it
automatically. The client calls `POST /oauth/bc-authorize` to start a
flow the user approves out of band on their own phone, then collects the tokens
at the token endpoint: in `poll` mode the client polls until the user approves,
and in `ping` mode the AS calls the client's notification endpoint when the
tokens are ready. FAPI-CIBA Draft 04 requires authorization servers to accept
unsigned backchannel authentication requests unless another FAPI 2.0 profile
requires signatures, so unsigned requests are the default. Optional signed
requests retain the FAPI-CIBA algorithm and lifetime policy.
RSA signatures on CIBA requests require a modulus of at least 2048 bits under
every algorithm policy. The default FAPI-CIBA list is the FAPI 1.0/FAPI 2.0
common subset `PS256` and `ES256`. An enforced list may also select legacy
`EdDSA` over Ed25519 or RFC 9864 `Ed25519`, as inherited from FAPI 2.0.
An explicit `ciba: [request_signing_algs: ...]` list selects a non-FAPI policy
unless paired with `enforce_fapi_alg_policy: true`. An enforced FAPI-CIBA list
is limited to `Attesto.SigningAlg.fapi_algs/0`.
Because signed CIBA request JWTs carry replay-sensitive `jti` values, a policy
that sets `ciba: [require_signed_request: true]` also requires an explicit
atomic `:replay_check`; the installer configures the cluster-safe Ecto
implementation.
The stored replay identity is a fixed-length digest scoped to the authenticated
client, not the raw `jti`.
An optional signed request is rejected unless a replay callback is configured;
plain requests remain available. Set
`ciba: [login_hint_token_types_supported: [...]]` to advertise the
ecosystem-specific FAPI-CIBA Draft 04 types accepted in `login_hint_token`.
Dynamic registration accepts the corresponding
`backchannel_endpoint_login_hint_token_types` array and carries it to the host
store.

Replaying an already-consumed `auth_req_id` at the token endpoint fails with
`invalid_grant` and revokes nothing from the first redemption (OpenID Connect
CIBA Core 1.0 defines no counterpart to RFC 6749 §4.1.2's authorization-code
replay revocation). The presenter still passes client authentication and any
bound DPoP proof key check, and refresh-token rotation reuse detection still
protects any issued refresh family.

### Device Authorization Grant (RFC 8628)

For **sign-in on input-constrained devices** — a smart TV, a CLI, an IoT box with
no browser or keyboard — mount the device grant with `attesto_routes(device:
true)` and enable `device_authorization: [enabled: true]`. With an explicit
`grant_types_supported` list, also include
`urn:ietf:params:oauth:grant-type:device_code`; only an unset catalog adds it
automatically. `POST /oauth/device_authorization` returns a `device_code` and a short
human-typable `user_code`; the user enters that code on a second device at the
verification page (`/oauth/device_verification`), while the device polls the
token endpoint with the `device_code` until the user approves.

[RFC 10027](https://www.rfc-editor.org/rfc/rfc10027.html) calls for controls
against cross-device consent phishing across device grants, CIBA, and wallet
flows. Prefer WebAuthn hybrid authentication when supported; use device grants
only when device constraints require them. Restrict initiation to trusted
clients or devices and rate-limit attempts. On approval screens, show the
requesting party, intended action, and consequence; make decline prominent and
ask users to reject requests they did not initiate. Codes, QR images, CIBA
binding messages, and DPoP alone do not establish that two devices belong to
the same user. Apply these policies in the host's initiation and approval
callbacks, and revoke grants and derived tokens when abuse is detected.

Replaying an already-consumed `device_code` at the token endpoint fails with
`invalid_grant` and revokes nothing from the first redemption (RFC 8628 defines
no counterpart to RFC 6749 §4.1.2's authorization-code replay revocation). The
presenter still passes client authentication and any bound DPoP proof key check,
and refresh-token rotation reuse detection still protects any issued refresh
family.

### Logout and session management

**Single-logout across relying parties and browser-session change detection.**
An ID Token minted for a session records the RPs to notify, and the end-session
flow fans out to them:

- **RP-Initiated Logout** (certified) — `GET`/`POST /oauth/end_session`, mounted
  with `attesto_routes(logout: true)`. An RP redirects the browser here to end
  the OP session and return to a registered `post_logout_redirect_uri`.
- **Back-Channel Logout** (certified) — the OP normally delivers a signed
  logout token asynchronously to every RP that registered a
  `backchannel_logout_uri`, so sessions end even when the user's browser never
  returns to those RPs. RP notifications for one session run concurrently and
  the default transport gives each request a fixed deadline. The Ecto store
  leases notification rows until each handoff is acknowledged, deferring
  failures with bounded exponential backoff and reclaiming work after a worker
  crash. The initial and maximum retry delays default to 30 and 3,600 seconds;
  configure them under `logout:`. The supervised sweeper retries due or expired
  leases in bounded batches on the next `sweep_interval_ms`. A custom
  logout-session store must provide its own persistent retry scheduler and
  backoff policy.
- **Front-Channel Logout** (certified) — the end-session page renders each RP's
  `frontchannel_logout_uri` in an iframe, so browser-reachable RPs clear their
  session within the same logout navigation.
- **Session Management** (certified) — `GET /oauth/check_session` serves the
  `check_session_iframe` and the authorization endpoint returns `session_state`,
  letting an RP detect a change to the OP login session without a full redirect.
  Mount with `attesto_routes(session_management: true)`.

## Protecting resources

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

Access tokens are self-contained and stay valid until `exp`. `POST
/oauth/revoke` revokes refresh tokens and their families only: it answers
`200` for a presented access token without revoking it, and revoking a refresh
token does not invalidate access tokens already issued from that family. The
one access token the library tracks is the one returned with an authorization
code, which is revoked when that code is replayed. Keep `:access_token_ttl`
short, or check `jti` against your own denylist where a resource needs
immediate revocation.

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

For first-party web flows, keep cookie semantics in your app and pass a generic
credential extractor to the plug:

```elixir
plug AttestoPhoenix.Plug.Authenticate,
  credential_from_conn: &MyAppWeb.Auth.access_token_from_cookie/1
```

The extractor returns `{:ok, :bearer, token}`, `{:ok, :dpop, token}`, or
`:missing`. Attesto still verifies the token through the same JWT/DPoP/mTLS
path; the cookie format and CSRF policy remain host concerns.

### DPoP target URI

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

### Req DPoP clients

`attesto_phoenix` is the server-side Phoenix layer. If you also use
[`Req`](https://hex.pm/packages/req) for OAuth clients in tests or internal
tooling, [`req_dpop`](https://hex.pm/packages/req_dpop) generates RFC 9449 DPoP
proofs that interoperate with `AttestoPhoenix.Plug.Authenticate`. It is not a
runtime dependency of this package; `attesto_phoenix` uses it only in tests as
an external client compatibility check.

## Principal and resource policy

A host can require exactly one resource for a dynamically registered public
client using its existing client metadata and `:authorize_scope` callback:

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

## Endpoint telemetry

`AttestoPhoenix.Telemetry` emits privacy-safe `:telemetry` spans (`:start`,
`:stop`, and `:exception`) for the three core authorization-server endpoints:

- `[:attesto_phoenix, :token, :start | :stop | :exception]` — metadata carries
  bounded `outcome`, `grant_type`, RFC `error`, bounded `reason` (such as
  `:refresh_token_expired`, `:refresh_token_revoked`, `:refresh_token_unknown`,
  `:client_unknown`, `:resource_not_allowed`), `client_id`, and `status` (plus
  `kind` on `:exception`).
- `[:attesto_phoenix, :registration, :start | :stop | :exception]` — metadata
  carries `action` (`:create`, `:show`, `:update`, `:delete`), `outcome`,
  RFC `error` (such as `"invalid_client_metadata"`, `"invalid_redirect_uri"`),
  bounded `reason`, `client_id`, and `status`.
- `[:attesto_phoenix, :authorization, :start | :stop | :exception]` — metadata
  carries `outcome` (`:ok`, `:interaction`, `:error`, `:exception`),
  `disposition` (`:redirect`, `:form_post`, `:direct`, `:interaction`), RFC
  `error` (such as `"invalid_scope"`, `"unauthorized_client"`,
  `"invalid_target"`), bounded `reason`, `client_id`, and `status`.

Attach to all nine events via `AttestoPhoenix.Telemetry.events/0`:

```elixir
:telemetry.attach_many(
  "attesto-phoenix-endpoints",
  AttestoPhoenix.Telemetry.events(),
  &MyApp.OAuthTelemetry.handle_event/4,
  nil
)
```

**Privacy and cardinality rules:**

- Tokens, client secrets, authorization codes, PKCE values, DPoP proofs, client
  assertions, request bodies, arbitrary claims, redirect URIs, `state`,
  `nonce`, raw exception messages, and stack traces are **never** placed in
  telemetry metadata.
- **Never use `client_id` as a metric label.** Its cardinality is unbounded and
  partially client-controlled on unauthenticated error paths. Use bounded fields
  (`outcome`, `grant_type`, `action`, `disposition`, `error`, `reason`,
  `status`) for metrics, and log or trace `client_id` instead.

## Error log messages

Every `Logger.error` call passes one of the fixed messages below. The values
that vary are Logger metadata, as atoms or strings: a failure reason from a
store or a host callback, the name of the callback, what the failure left
undone. The default formatter prints a metadata key only when it is listed:

```elixir
config :logger, :default_formatter,
  metadata: [
    :reason,
    :operation,
    :callback,
    :continuation,
    :consequence,
    :termination,
    :action,
    :work,
    :detail,
    :repo,
    :schema_prefix
  ]
```

`:reason` is a term returned or raised by a host callback or a store, rendered
with `inspect/1` unless it is an atom or a string. Leave it out of a log
destination that must not receive those values.

- `:authenticate_resource_owner callback is not configured`
- `AttestoPhoenix: missing-sweeper signal capacity is exhausted; additional unmonitored cleanup targets may be suppressed temporarily.`
- `AttestoPhoenix: sweeper lifecycle monitor is unavailable; cleanup supervision could not be verified`
- `authenticate_resource_owner callback returned an invalid result`
- `authenticate_resource_owner returned {:none} without prompt=none`
- `authorization code carried a malformed private context; no token was issued`
- `authorization code carries private context but no :authorization_code_completion callback is configured; no token was issued`
- `authorization code claims rejected after private context insertion: combined claims are not portable`
- `authorization code claims rejected: reserved private context key`
- `authorization code issuance callback refused with an inapplicable error; answered server_error`
- `authorization code issuance failed`
- `authorization code private context rejected`
- `callback did not return the continuation result unchanged`
- `callback returned a result after the continuation terminated; partial writes may have occurred`
- `callback returned without invoking the continuation`
- `callback substituted a result after the continuation succeeded`
- `callback terminated after the continuation started; partial writes may have occurred`
- `callback terminated after the continuation succeeded`
- `ciba id token mint failed`
- `ciba id token mint failed: missing client_id`
- `consent callback returned an invalid result`
- `continuation callback failed`
- `continuation produced an unusable result`
- `continuation was invoked from a process that does not own it`
- `continuation was invoked more than once or after its scope ended`
- `end_session: no :terminate_session callback configured`
- `error renderer did not return a sent connection`
- `id token mint failed`
- `id token mint failed: missing client_id`
- `logout session store lease failed; verify the Attesto Phoenix 4.2 migration is applied`
- `max_age was requested but the host returned an unusable authentication`
- `prompt=login was requested but the host returned an unusable authentication`
- `public-client authorization requires an explicit :consent callback`
- `credential authorization_details require an explicit :consent callback`
- `refresh token issuance failed`
- `refresh token issuance returned an invalid result`
- `refresh token rotation temporarily unavailable; retry the request`
- `token mint failed`
- `token operation failed`
- `userinfo: the client's userinfo_signed_response_alg is not a supported signing algorithm`
- `verify_dummy_client_secret callback failed; unknown clients are distinguishable by timing`

## Database migration

The generated migration owns the operational tables backing the attesto store
behaviours: authorization codes, refresh tokens and family revocations, device
codes, CIBA requests, logout sessions, DPoP nonces and replay records, pushed
authorization requests, Client ID Metadata cache entries, and consent grants.
It does **not** own a clients table; that remains behind your `:load_client`
callback.

For a fresh database, generate the complete schema:

```bash
mix attesto_phoenix.gen.migration --repo MyApp.Repo
```

Existing 2.x databases must not use that command. Generate the 3.0, 3.1, 3.4,
3.6, 3.7, 4.2, 4.5, and 4.19 upgrade migrations, in that order. Keep writers
stopped for the milestones through 4.5 and follow the stopped-cutover guide
above. Apply 4.19 before rolling nodes to 4.19.0 or later; that migration does
not need writers stopped. Existing 3.x and 4.x installations generate only the
later migrations they have not already applied:

```bash
mix attesto_phoenix.gen.migration --upgrade 3.0 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.1 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.4 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.6 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 3.7 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.2 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.5 --repo MyApp.Repo
mix attesto_phoenix.gen.migration --upgrade 4.19 --repo MyApp.Repo
```

The 3.6 migration widens cached Client ID Metadata URLs to `TEXT`. The 3.7
migration adds authorization-code replay retention. Historical successful code
rows linked to refresh families receive a NULL deadline. The sweeper retains
them while an unexpired refresh-token descendant exists and deletes them after
the family ends. The 4.2 migration adds durable logout-delivery leases (see
[Upgrading to 4.2](#upgrading-to-42)). The 4.5 migration removes the
255-character limit from client- and request-supplied columns (see
[Upgrading to 4.5](#upgrading-to-45)). The 4.19 migration only adds the nullable
`authorization_family_id` column to `attesto_authorization_codes`; see the
[rolling-deploy steps](guides/consumer_migration.md#authorization-code-retention-upgrade).

When the host configures a non-default `schema_prefix`, the generator picks it
up automatically from `config :attesto_phoenix, otp_app: ...` (or the current
Mix project's app), so the command above remains aligned with runtime Ecto
queries. Pass `--schema-prefix` to override it explicitly. This option selects
one PostgreSQL schema through Ecto's `prefix:` option; it does not alter the
canonical table names.

The 2.x host `:table_prefix` key, separate package-level
`config :attesto_phoenix, :table_prefix` setting, and `--table-prefix` generator
flag are rejected in 3.0. In v2.14.2 the generator could prepend a value to
table names in `public`, while most runtime stores queried canonical public
tables and only the CIBA store and sweeper used it as an Ecto schema prefix.
The setting therefore cannot be silently translated into one 3.0 schema.
Remove every old setting, inventory the actual source tables, and follow the
[3.0 schema-prefix upgrade guide](guides/upgrade_3_0_schema_prefix.md) before
deploying. Stop if more than one candidate for a logical table is non-empty.

The generated migration passes that prefix to both the table and every index;
it does not prepend the prefix to the table or index name. In particular, its
refresh-generation constraint is the named index
`attesto_refresh_tokens_family_id_generation_index` shown above.

Then run it:

```bash
mix ecto.migrate
```

The generated 3.1 migration promotes the canonical historical
`attesto_authorization_codes(code_hash)` unique index to the table's primary
key in place. It validates the complete catalog definition before changing or
adopting the object. A custom or renamed index requires a separately reviewed
migration; the generator will not infer equivalence from its columns alone.

For a deployment already running 3.0, the later application update and this
3.1 schema migration may run in either order: the code recognizes both the
historical unique-index name and the new primary-key constraint. That ordering
flexibility does not relax the stopped procedure for a direct 2.x upgrade;
apply both generated migrations before starting any 3.x writer.

The forward operation reuses the existing index, but still requests an
`ACCESS EXCLUSIVE` lock; run it in the stopped cutover with its short
transaction-local `lock_timeout`. Rollback rebuilds the historical unique
index and is therefore slower.

For logical replication, migrate the subscriber first and the publisher
second, before publishing `UPDATE` or `DELETE` for this table. The generated
migration preserves an explicit replica-identity selection across promotion
and rollback. See the guide above for operational details.

### Clustering

Every mutable OAuth store has a Postgres-backed implementation, so a clustered
or load-balanced deployment holds no OAuth state per node — a request can bounce
across machines mid-flow. Access tokens are stateless signed JWTs (any node
validates any token against the shared keystore); everything else lives in
Postgres with atomic single-use enforcement (conditional `UPDATE` for
authorization codes and nonces, `DELETE … RETURNING` for PAR references,
`INSERT … ON CONFLICT` for the replay cache, and a family-serialized refresh
transaction). Refresh rotation locks the family and parent, consumes the
parent, inserts exactly one child,
and persists the authenticated-encrypted retry state in one database
transaction. Matching concurrent retries therefore receive the committed
successor, while reuse and revocation remain serialized against new family
members; no partially rotated family is observable.

To be fully clusterable, wire the Ecto stores (the `mix attesto_phoenix.install`
config block does this by default):

```elixir
code_store:    AttestoPhoenix.Store.EctoCodeStore,
refresh_store: AttestoPhoenix.Store.EctoRefreshStore,
nonce_store:   AttestoPhoenix.Store.EctoNonceStore,
replay_check:  {AttestoPhoenix.Store.EctoReplayCheck, :check_and_record},
par_store:     AttestoPhoenix.Store.EctoPARStore,
logout_session_store: AttestoPhoenix.Store.EctoLogoutSessionStore
```

The Ecto refresh store also needs the stable
`ATTESTO_REFRESH_SUCCESSOR_SECRET` runtime setting shown in
[Configuration](#configuration) whenever
`refresh_token_rotation_grace_seconds` is greater than zero (the default).

Single-node deployments may instead use the in-memory ETS implementations for
nonces, replay, and PAR; the Ecto variants exist for clustered correctness.
Signed CIBA still requires an explicit `:replay_check`, so a single-node host
using ETS must supervise `{Attesto.DPoP.ReplayCache, single_node?: true}` and point the callback at
`&Attesto.DPoP.ReplayCache.check_and_record/2`.
**PAR is the one to watch**: its default is single-node ETS, but FAPI 2.0
*requires* PAR, so a clustered FAPI deployment must set
`par_store: AttestoPhoenix.Store.EctoPARStore` or a pushed `request_uri` will not
resolve on the node that later handles `/authorize`.
When `require_pushed_authorization_requests: true`, any custom PAR store must
also implement atomic `take/1`; configuration rejects fetch-only stores.

## Local HTTPS for development

attesto requires an **https** issuer (RFC 8414 §2), so a plain `http://localhost`
dev server can't drive the OAuth / MCP flow — and there is deliberately no
"disable https" switch. Instead, serve a locally-trusted
[mkcert](https://github.com/FiloSottile/mkcert) certificate so `https://localhost`
works with no tunnel and no downgrade.

Generate the certificate once:

```bash
mix attesto_phoenix.gen.dev_https
```

Then wire it into `config/dev.exs` in one line:

```elixir
config :my_app, MyAppWeb.Endpoint,
  https: AttestoPhoenix.DevTLS.https_opts(port: 4443)
```

Point your issuer at `https://localhost:4443` and discovery, DPoP, and the RFC
8707 resource identifiers all line up. `AttestoPhoenix.DevTLS.https_opts/1`
raises (pointing back at the generator) if the certificate is missing — it never
falls back to http. See the [Local HTTPS guide](guides/local_https.md) for the
full walkthrough and the tunnel-vs-mkcert tradeoff.

## Guides and examples

- [Upgrading to 6.0](guides/upgrade_6_0.md) - declare per-client grant types and
  a consent callback before upgrading.
- [Upgrading to 5.0](guides/upgrade_5_0.md) - adopt the FAPI-CIBA Draft 04
  unsigned-request default and coordinate Attesto 2.33.0.
- [Upgrading to 4.0](guides/upgrade_4_0.md) - update the deferred-credential
  callback, coordinate Attesto 2.4.0, and apply missing migration milestones.
- [Example configurations](guides/examples.md) - confidential and public-client
  configuration sketches.
- [3.0 schema-prefix cutover](guides/upgrade_3_0_schema_prefix.md) - inventory
  the mixed 2.x candidates, move only verified sources, and cut over to one
  canonical schema.
- [Local HTTPS for development](guides/local_https.md) - serve a locally-trusted
  mkcert certificate so the OAuth / MCP flow runs over `https://localhost` with no
  tunnel and no downgrade.
- [Consumer migration](guides/consumer_migration.md) - moving from a custom or
  legacy OAuth route surface while keeping historical migrations compiling.
- [Proxy and canonical host](guides/proxy_canonical_host.md) - issuer,
  forwarded header, and HTTPS behavior behind proxies/CDNs.
- [Replay and nonce production notes](guides/replay_nonce_production.md) -
  shared-store requirements for clustered DPoP replay and nonce handling.
- [Error envelope hooks](guides/error_envelope.md) - using `:send_error` and
  related callbacks to keep a host application's API error format.
- [Identity Assertion grant (ID-JAG / MCP EMA)](guides/identity_assertion_grant.md) -
  enabling the `jwt-bearer` grant, configuring trusted issuers, and wiring the
  subject-resolution callback.
- [Post-quantum deployment (ML-DSA)](guides/post_quantum.md) - explicit opt-in
  RFC 9964 ML-DSA access tokens, classical client-facing defaults, JWKS overlap,
  and four-phase rollout.
- [Livebook demo](notebooks/attesto_phoenix_demo.livemd) - a self-contained
  Phoenix/Bandit resource-server demo using `Req` + `req_dpop`.

## Development

```bash
mix deps.get
mix precommit
mix test --include ecto   # requires Postgres
```

## License

MIT. See [LICENSE](LICENSE).
