# Upgrading

This page lists what a host does when moving between releases: the database
migrations in order, then the changes each release needs, oldest first. Read
from the release you run now to the release you are moving to. The
[CHANGELOG](../CHANGELOG.md) has the full history of each release.

## Version guides

| Moving to | Read |
| --- | --- |
| 3.0 from 2.x | [Upgrading from 2.x](#upgrading-from-2-x-to-3-0) and the [3.0 schema-prefix cutover](upgrade_3_0_schema_prefix.md) |
| 3.4.1 | [3.4.1 security upgrade](upgrade_3_4_1_security.md) |
| 3.5 | [Upgrading to 3.5](upgrade_3_5.md) |
| 4.0 | [Upgrading to 4.0](upgrade_4_0.md) |
| 4.2, 4.3, 4.5, 4.22 | the sections below |
| 4.19 | [Authorization-code retention upgrade](consumer_migration.md#authorization-code-retention-upgrade) |
| 5.0 | [Upgrading to 5.0](upgrade_5_0.md) |
| 6.0 | [Upgrading to 6.0](upgrade_6_0.md) |
| 6.2 | [Access-token link upgrade](consumer_migration.md#access-token-link-upgrade) |

Replacing a different OAuth provider with this package is covered in
[Migrating from an existing OAuth provider](consumer_migration.md).

## Migration milestones

A fresh database uses the single create-table migration described in
[Database, sweeper and clustering](database.md). Never run that migration
against an existing database. An existing installation generates and applies
every milestone it has not already applied, in this order:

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
mix ecto.migrate
```

For a dedicated PostgreSQL schema, add the same `--schema-prefix` used by the
runtime stores to every command, for example
`mix attesto_phoenix.gen.migration --upgrade 3.0 --repo MyApp.Repo --schema-prefix oauth`.

Keep every token writer stopped for the milestones through 4.5. The 4.19
migration only adds a nullable column and the 6.2 migration only adds a table;
apply each before rolling nodes to that release or later, with no writer stop
required. Do not generate a second migration for a milestone already present
under another timestamp.

| Milestone | Change |
| --- | --- |
| 3.0 | Adds the unique `(family_id, generation)` index, creates the durable `attesto_refresh_family_revocations` table, and backfills every currently revoked family. |
| 3.1 | Promotes the historical `attesto_authorization_codes(code_hash)` unique index to the primary key. |
| 3.4 | Adds nullable `family_expires_at` and `attestation_jkt` columns to refresh tokens, and widens an existing CIBA `client_notification_token` column to `TEXT` (the specification's maximum is 1,024 characters). It skips the CIBA change when that table is absent. |
| 3.6 | Widens cached Client ID Metadata URLs to `TEXT`. |
| 3.7 | Adds authorization-code replay retention. Historical successful code rows linked to refresh families receive a NULL deadline; the sweeper retains them while an unexpired refresh-token descendant exists and deletes them after the family ends. |
| 4.2 | Adds durable logout-delivery identifiers and leases. See [4.2](#upgrading-to-4-2). |
| 4.5 | Removes the 255-character limit from client- and request-supplied columns. See [4.5](#upgrading-to-4-5). |
| 4.19 | Adds the nullable `authorization_family_id` column to `attesto_authorization_codes`. |
| 6.2 | Creates `attesto_access_token_links` and its indexes. |

Each migration validates a pre-existing canonical object before adopting it
and aborts on a malformed or ambiguous layout. If lock contention, duplicate
generations, or a catalog check stops a migration, keep writers stopped and
investigate; never delete rows or replace an index merely to make the
migration pass. A DBA-managed deployment can review and apply the generated
files through its normal schema-change process.

## Upgrading from 2.x to 3.0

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
guide](upgrade_3_0_schema_prefix.md); do not infer it from configuration.

Remove every legacy `:table_prefix` setting after the database inventory and
before running the generator. The generator refuses that retired key even when
`--schema-prefix` is explicit, because the 2.x value cannot identify one safe
source layout.

The 2.x host `:table_prefix` key, separate package-level
`config :attesto_phoenix, :table_prefix` setting, and `--table-prefix` generator
flag are rejected in 3.0. In v2.14.2 the generator could prepend a value to
table names in `public`, while most runtime stores queried canonical public
tables and only the CIBA store and sweeper used it as an Ecto schema prefix.
The setting therefore cannot be silently translated into one 3.0 schema.
Remove every old setting, inventory the actual source tables, and follow the
[3.0 schema-prefix upgrade guide](upgrade_3_0_schema_prefix.md) before
deploying. Stop if more than one candidate for a logical table is non-empty.

Review any custom store modules and configuration against the 3.0 contracts:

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
  registration endpoint admits only `authorization_code`, `refresh_token`, and
  the device grant by default (see [4.3](#upgrading-to-4-3)).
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

### Rollback

Rollback is deliberately guarded. It refuses to drop a tombstone unless every
corresponding legacy refresh-token row exists and has `family_revoked = true`.
A missing row or a family with mixed true and false rows is rejected because
2.x cannot represent that durable revocation safely. Keep 3.x writers stopped
during rollback too. Before starting 2.x, also wait out the longest active
refresh retry deadline (or accept that an honest retry can be treated as reuse),
because 2.x cannot recover 3.x successor envelopes.

### Sweeper and successor secret

Keep `AttestoPhoenix.Store.Sweeper` supervised after the host repo and set a
positive `:sweep_interval_ms`; see
[Database, sweeper and clustering](database.md#the-sweeper). Upgrading to a
release that introduces the sweeper's runtime monitor requires an application
or node restart; hot code reload alone does not start new OTP application
children.

If the bundled `AttestoPhoenix.Store.EctoRefreshStore` retains the default
positive retry grace, set one stable `ATTESTO_REFRESH_SUCCESSOR_SECRET` of at
least 32 bytes on every node before boot; see
[Refresh tokens](refresh_tokens.md#rotation-grace-and-the-successor-secret).

After a stopped cutover from 2.x to 3.0, the refresh store also accepts the v1
successor envelope written by 2.x. That compatibility path has a reduced
binding: the ciphertext is authenticated but is not cryptographically tied to
its parent or family, so the store additionally requires durable child lineage
before it can expose a recovered successor. Complete the upgrade and allow the
sweeper to redact v1 state; new writes are always v2-bound.

## Upgrading to 3.1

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
and rollback. See the
[3.0 schema-prefix cutover guide](upgrade_3_0_schema_prefix.md) for operational
details.

## Upgrading to 3.4

The Ecto schema requires the nullable `family_expires_at` and
`attestation_jkt` columns even when `refresh_token_max_lifetime` is unset.
Apply the 3.4 migration, then upgrade every refresh-token writer before
issuing deadline-bound or attestation-bound families.

Attested refresh families created before 3.4 do not contain the Client
Instance Key binding and fail closed; revoke them and have their clients
authorize again.

## Upgrading to 3.4.1 and 3.5

Version 3.4.1 requires each presented authentication method to match the
client's registered `token_endpoint_auth_method`, binds refresh families to
the configured issuer, requires raw request-body preservation for
duplicate-parameter detection, and changes the default consent behavior for
public clients. Existing unbound refresh families require reauthorization
under the default policy. Read the
[3.4.1 security upgrade guide](upgrade_3_4_1_security.md) and the
[3.5 migration policies](upgrade_3_5.md) before deploying. Version 3.5 adds an
explicit single-issuer rolling migration, registration profiles, missing
body-reader diagnostics, and registered-method observation options; it retains
strict issuer and authentication defaults.

## Upgrading to 4.0 and 4.1

Version 4.0 changes the successful `:build_deferred_credential` callback result
so completed credentials always retain the holder binding proven by the
original request. It also requires Attesto 2.4.0 and the 3.7 replay-retention
migration. Read the [4.0 upgrade guide](upgrade_4_0.md) before deploying;
it includes the callback example and the complete ordered migration commands
through 4.19.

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

## Upgrading to 4.19

Apply the 4.19 migration before rolling nodes to 4.19.0 or later; a host
upgrading without it gets SQL errors from the code store. Follow the
[rolling-deploy steps](consumer_migration.md#authorization-code-retention-upgrade).

## Upgrading to 4.22

AttestoPhoenix 4.22 refuses requests that 4.21 accepted. It has no database
migration. A host makes four changes; the first three also work on 4.21, so
they can be deployed before the library is upgraded.

### Install the body reader

A protocol `POST`, `PUT` or `PATCH` with a form or
JSON body is refused with a 400 unless
`AttestoPhoenix.DuplicateParameterGuard.read_body/2` read it, and a
`multipart` body on a protocol endpoint is always refused. Set the reader on
the endpoint's `Plug.Parsers`, as
[Routes and endpoints](routes.md#the-request-body-reader) shows:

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

### Put authorization `POST` parameters in the body

A `POST` to the authorization endpoint with any query string is refused.

### Send `Referrer-Policy: strict-origin` on the consent page, from the issuer's origin

`AttestoPhoenix.Interaction.decide/4` requires an `Origin` header
that names the issuer's origin. A page with `Referrer-Policy: no-referrer`
makes the browser send `Origin: null`, which is refused, as is a request with
no `Origin` and one from the origin the request reached when that is not the
issuer's. A development server sets its issuer to the origin it serves. A
host's logout-confirmation handler can apply the same rule with
`AttestoPhoenix.Interaction.same_origin_request?/1`.

### State the node count where the local replay cache starts

A host that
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
metadata; see [Error log messages](observability.md#error-log-messages).

## Upgrading to 5.0

Adopt the FAPI-CIBA Draft 04 unsigned-request default and coordinate Attesto
2.33.0. See [Upgrading to 5.0](upgrade_5_0.md).

## Upgrading to 6.0

Declare per-client grant types, a consent callback when registration is
enabled, and the dummy secret check before upgrading. See
[Upgrading to 6.0](upgrade_6_0.md).

## Upgrading to 6.2

Apply the 6.2 migration before rolling nodes to 6.2.0 or later. On 6.2.1 and
later a node started before the migration fails at startup. Follow the
[access-token link steps](consumer_migration.md#access-token-link-upgrade).
