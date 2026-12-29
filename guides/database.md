# Database, sweeper and clustering

The bundled stores keep all mutable OAuth state in PostgreSQL through the
host's Ecto repo. This guide covers the migration for a fresh database, the
schema prefix, the sweeper process, and what a multi-node deployment has to
configure. For an existing database, see [Upgrading](upgrading.md).

## Tables

The generated migration owns the operational tables backing the attesto store
behaviours: authorization codes, refresh tokens and family revocations,
access-token links, device codes, CIBA requests, logout sessions, DPoP nonces
and replay records, pushed authorization requests, Client ID Metadata cache
entries, and consent grants. It does **not** own a clients table; that remains
behind your `:load_client` callback.

For a fresh database, generate the complete schema and run it:

```bash
mix attesto_phoenix.gen.migration --repo MyApp.Repo
mix ecto.migrate
```

Never run the fresh create-table migration against an existing database.
Existing installations generate the upgrade migrations they have not applied;
[Upgrading](upgrading.md#migration-milestones) lists them in order.

## Schema prefix

For a fresh installation in a non-default PostgreSQL schema, pass the same
schema to the installer and the migration generator:

```bash
mix attesto_phoenix.install --schema-prefix oauth
mix attesto_phoenix.gen.migration --repo MyApp.Repo --schema-prefix oauth
```

When the host configures a non-default `schema_prefix`, the generator picks it
up automatically from `config :attesto_phoenix, otp_app: ...` (or the current
Mix project's app), so a command without the flag stays aligned with runtime
Ecto queries. Pass `--schema-prefix` to override it explicitly. This option selects
one PostgreSQL schema through Ecto's `prefix:` option; it does not alter the
canonical table names.

The generated migration passes that prefix to both the table and every index;
it does not prepend the prefix to the table or index name. In particular, its
refresh-generation constraint is the named index
`attesto_refresh_tokens_family_id_generation_index`.

The 2.x `:table_prefix` settings and the `--table-prefix` generator flag are
rejected; see the
[3.0 schema-prefix cutover guide](upgrade_3_0_schema_prefix.md).

## The sweeper

`AttestoPhoenix.Store.Sweeper` removes expired rows, irreversibly redacts
encrypted refresh-successor state on the first scheduled sweep after its
retry window has passed, and retries due back-channel logout deliveries.
Supervise it after your repo and set a positive `:sweep_interval_ms`:

```elixir
# lib/my_app/application.ex
children = [
  MyApp.Repo,
  {AttestoPhoenix.Store.Sweeper,
   config: AttestoPhoenix.Config.from_otp_app(:my_app)}
]
```

`mix attesto_phoenix.install` adds this child and the 60-second sweep interval,
and adds the child again idempotently when rerun. `:sweep_interval_ms` sets the
interval but does not start the process.

- Supervise one sweeper per independent `{repo, schema_prefix}` pair when the
  host serves multiple request-scoped profiles. Never share one sweeper across
  schemas or start duplicate sweepers for the same pair.
- Use `AttestoPhoenix.Store.Sweeper.verify_running!/1` in a readiness check.
- Store mutations emit a bounded asynchronous warning when no worker is
  registered.
- A custom cleanup job must both prune expired rows and redact expired
  successor ciphertext. It can register from its own `init/1` with
  `AttestoPhoenix.Store.Sweeper.register_cleanup_worker/1`, or register
  another PID with `AttestoPhoenix.Store.Sweeper.register_cleanup_worker/2`. A registration for a still-live PID survives an
  `:attesto_phoenix` application restart in the same VM; register again when
  that worker itself restarts or on a new node boot.
- The sweeper refuses to start when the `attesto_access_token_links` table is
  missing, and names the migration command to run.
- Durable refresh-family revocation tombstones are never swept.

Scheduled sweeps with `cluster_lock: {:advisory, key}` hold a session lock on one
checked-out connection and use a separate transaction for redaction and each
table deletion. `sweep_once/2` remains inside a caller transaction. Sweeps skip
rows another transaction has locked and handle them on a later sweep. See
`AttestoPhoenix.Revocation` for the code/refresh-table lock order.

### Authorization-code retention

A claimed authorization code is kept for a five-minute finalization window so
the sweeper cannot erase it while token issuance is still running. A redeemed
code is kept through code and access-token expiry and while the refresh-token
table holds an unexpired member of the family it produced. Rows for families
with no recorded deadline are deleted after the family ends.
[Authorization-code retention upgrade](consumer_migration.md#authorization-code-retention-upgrade)
has the full retention rules.

## Clustering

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
`ATTESTO_REFRESH_SUCCESSOR_SECRET` runtime setting whenever
`refresh_token_rotation_grace_seconds` is greater than zero (the default).
See [Refresh tokens](refresh_tokens.md#rotation-grace-and-the-successor-secret).

Single-node deployments may instead use the in-memory ETS implementations for
nonces, replay, and PAR; the Ecto variants exist for clustered correctness.

- A host that supervises `Attesto.DPoP.ReplayCache`, the default replay check
  for DPoP proofs and jwt-bearer assertions, starts it as
  `{Attesto.DPoP.ReplayCache, single_node?: true}`. A deployment with more
  than one node sets
  `replay_check: &AttestoPhoenix.Store.EctoReplayCheck.check_and_record/2` on
  every node and does not supervise the cache.
- Signed CIBA requires an explicit `:replay_check`, so a single-node host
  using ETS points the callback at
  `&Attesto.DPoP.ReplayCache.check_and_record/2`.
- The default PAR store is single-node ETS. FAPI 2.0 requires PAR, so a
  clustered FAPI deployment sets
  `par_store: AttestoPhoenix.Store.EctoPARStore`; otherwise a pushed
  `request_uri` does not resolve on the node that later handles `/authorize`.
- When `require_pushed_authorization_requests: true`, any custom PAR store
  must also implement atomic `take/1`; configuration rejects fetch-only
  stores.

[Replay and nonce stores in production](replay_nonce_production.md) explains
why the in-memory DPoP stores are unsafe across nodes.

## Custom stores

A custom `Attesto.RefreshStore` provides one atomic, family-serialized
`rotate/4` transaction that commits the parent, child, retry state, and family
revocation checks together. A custom `Attesto.DeviceCodeStore` returns the
full entry from `lookup_user_code/1` and `get/1`, and implements atomic,
time-aware `approve/3`, `deny/2`, `poll/2`, and `consume/2` transitions, passing
the `:now`/`:interval` values supplied in the callback options through the
store's guards. A custom `Attesto.CodeStore` implements every callback in that
behaviour. A custom logout-session store is covered in
[Logout and session management](logout.md#requirements).
