# Migrating to Attesto from an existing OAuth provider

A checklist for replacing an existing OAuth/OIDC provider (a hand-rolled
provider or an `ex_oauth2_provider`-style library) with the `attesto` /
`attesto_phoenix` stack.

## 1. Mount the routes

Add the router macro and mount the endpoints. The well-known documents are
always at the host root (RFC 8615); the OAuth endpoints live under your chosen
prefix:

```elixir
use AttestoPhoenix.Router

pipeline :attesto_phoenix_config do
  plug AttestoPhoenix.Plug.PutConfig, otp_app: :my_app
end

scope "/" do
  attesto_routes(pipeline: :attesto_phoenix_config, registration: true)
end
```

## 2. Configure the host callbacks

Build an `AttestoPhoenix.Config`. The recommended production shape is the named
behaviours - `AttestoPhoenix.ClientStore`, `AttestoPhoenix.PrincipalStore`,
`AttestoPhoenix.ScopePolicy`, `AttestoPhoenix.ConsentPolicy`,
`AttestoPhoenix.RegistrationStore`, `AttestoPhoenix.EventSink` - wired into the
matching Config keys. See [Example configurations](examples.md) for minimal
configs and [Configuration](configuration.md) for the callbacks.

Declare protocol capability explicitly. OIDC hosts should set
`openid_provider: true` (also the compatibility default); OAuth-only hosts set
it to `false` and may mount routes with
`openid_configuration: false, userinfo: false`. Signing keys are required by
both protocols and do not imply OIDC support.

Point the library's global resolver and Ecto-backed stores at the same host:

```elixir
config :attesto_phoenix, otp_app: :my_app, repo: MyApp.Repo
```

## 3. Map your existing client store

Your old provider already has a client table. Point `:load_client`,
`:verify_client_secret`, `:verify_dummy_client_secret`, `:client_auth_method`, `:client_grant_types`, `:client_id`,
`:client_redirect_uris`, and `:client_public?` at it. You do not need to migrate the rows into a new schema;
you need callbacks that read your existing rows.

`:client_auth_method` must return the client's trusted registered
`token_endpoint_auth_method`, including the distinction between Basic and POST.
Confidential authentication fails closed without this callback from 3.4.1;
see the [security upgrade guide](upgrade_3_4_1_security.md).

`:client_grant_types` must return the grant types the client is registered for.
A client whose list does not name `client_credentials`, token exchange or JWT
bearer cannot use them.

## 4. Remove the runtime provider, keep historical migrations

This is the step that trips people up. When you delete the old provider
dependency:

  * **Remove the runtime code** - the old provider's plugs, routes, and any
    `use OldProvider.X` lines.

  * **Keep the historical migrations working.** Your repo's migration history
    still references the old provider's tables and, sometimes, helper modules
    the old provider exposed at migration time. If you delete the dependency
    outright, `mix ecto.migrate` on a fresh database fails when it reaches
    those old migrations.

    Options that keep history runnable:

      - Leave the old migrations as-is and keep a thin compatibility shim for
        any module they reference, OR
      - Squash the historical migrations into a single baseline that no longer
        references the removed dependency (only safe once every environment is
        past those migrations), OR
      - Replace the dependency-specific calls inside the old migration files
        with the raw SQL they generated, so the migration no longer needs the
        dependency at all.

    Pick one before removing the dep from `mix.exs`. Do not remove the dep and
    discover the break on the next clean deploy.

## 5. Scope and token claims

Move scope policy into `:authorize_scope` (or `AttestoPhoenix.ScopePolicy`) and
the principal/claim shaping into `:build_principal` /
`:build_userinfo_claims`. Attesto owns the JWT/JWKS/DPoP mechanics; your host
owns who the subject is and which scopes a client may hold.

With `openid_provider: true`, config adds `openid` once to the
authorization-server catalog. Discovery, dynamic-registration validation,
registration defaults, and the default authorization policy then read the same
catalog. This does not update existing client rows or bypass host callbacks;
migrate existing clients that should be allowed to request `openid` through
your normal client-policy process. Protected-resource and MCP tool catalogs
stay separate and never receive this identity scope automatically. Configure
the bundled RFC 9728 document with `protected_resource_scopes_supported`. Its
root and optional path-inserted URI describe the same resource and share that
catalog. Multi-resource hosts must publish a separate metadata document and
scope catalog per resource, for example with `attesto_mcp`'s per-resource
router.

## 6. Verify discovery

Fetch `/.well-known/oauth-authorization-server` and
`/.well-known/openid-configuration` and confirm every advertised endpoint URL
points at a route you actually mounted.

## Note for a `/mcp/oauth` (or any non-`/oauth`) consumer

If you mount the OAuth endpoints somewhere other than `/oauth` - for example
under `/mcp/oauth` to avoid colliding with a legacy provider at `/oauth` - set
the mount once:

```elixir
oauth_path_prefix: "/mcp/oauth"
```

With that set, the discovery documents and the RFC 7591
`registration_client_uri` advertise the `/mcp/oauth/*` paths automatically, and
`AttestoPhoenix.Config.to_attesto_config/2` passes the resolved token path into
the core config for you. A consumer that previously hand-passed
`token_endpoint_path: "/mcp/oauth/token"` into `to_attesto_config/2` can drop
that argument once `:oauth_path_prefix` is set, since the resolver now derives
it. (Explicit per-endpoint overrides such as `:token_path` still win if you
need a path that does not follow the prefix.)

The bundled `attesto_routes/1` macro mounts fixed `/oauth/*` tails. For this
prefix, mount it with `prefix: "/mcp"` (or put it in a surrounding `/mcp`
scope), so the physical routes and advertised URLs agree. An explicit override
such as `token_path: "/mcp/oauth/token2"` changes metadata only; add a matching
host route when using one. The installer accepts only `/oauth` or a prefix that
ends in `/oauth`, using literal slash-separated segments with letters, digits,
`_`, or `-`; it rejects other values before changing files.

## Access-token link upgrade

1. Generate `mix attesto_phoenix.gen.migration --upgrade 6.2` and apply it
   while old nodes run. It only creates `attesto_access_token_links` and its
   indexes; earlier releases ignore the table.
2. Roll nodes to 6.2.0 or later. No drain or service stop is required.

New nodes link every access token minted at refresh or by token exchange to
its refresh family, so revoking the family after authorization-code reuse
revokes those tokens too. Tokens minted by an old node during the roll are not
linked and keep the earlier behaviour: they stay valid until they expire. On
6.2.1 and later, a node started before the migration fails at startup: the
packaged sweeper refuses to start and names the migration command. Without
the packaged sweeper, refresh, token exchange and the revocation check raise
the same message.

## Authorization-code retention upgrade

1. Generate `mix attesto_phoenix.gen.migration --upgrade 4.19`
   and apply it with the usual Ecto migration command while old nodes run.
2. Roll nodes to the new release. No drain or service stop is required.
3. Confirm every node runs the new release before relying on binding-aware replay
   handling for every request.

The migration is additive: `consumed_at`, `consumed_success`, `family_id`,
`replay_retain_until` and access-token linkage retain their previous meanings.
The store derives live, claimed and redeemed states from those columns. The
self-contained Ecto migration adds one nullable `authorization_family_id` column;
its down migration removes that column. No database triggers, functions or rules
are installed or inspected. The existing `subject` supplies redemption subject.
The existing pending `access_token_revoked_at` marker supplies the one revocation
flag for replay and grant cut-off. It conservatively denies linked access tokens
immediately; core controls refresh-family revocation at finish.

During the roll, a request reaching an old node still spends a code on a failed
comparison and still revokes on a non-matching replay. A new node refuses either
without changing the store. Both versions share one atomic claim predicate, so
only one can redeem a code. Matching replay containment works across versions.
Expiry refuses only live codes; retained claimed or redeemed codes can still
trigger matching replay containment after their code expiry.

Both sweepers keep claimed rows through a fixed five-minute reservation after
claim. They may then delete a claim once its code and linked access token expire.
Redeemed rows remain through code and access-token expiry and while the bundled
refresh table holds an unexpired family member, even for families without a
maximum lifetime. When a host uses an external refresh store, the sweeper uses
the recorded family deadline instead, retaining indefinitely if none is known.
A deleted code returns `invalid_grant`; if deletion wins against finish, core
revokes the newly issued family and access-token link and returns no tokens.
Never reopen a claimed code.

New transitions copy original family provenance only before a row is finished.
Live and claimed reads fall back to `family_id`; redeemed reads use only
`authorization_family_id`. An old finalization can overwrite original provenance
before a new writer copies it; that redeemed row reports nil provenance. No
sentinel is used, and unavailable history is never inferred from the redemption
family. Client, redirect URI, PKCE and DPoP bindings remain unchanged.

The migration takes PostgreSQL DDL locks but does not backfill or update rows.
Use the host's usual lock-timeout practices. An application rollback leaves the
additive column in place. Run the down migration only after all new writers
have been rolled back. Fresh installations receive the same nullable column.

A custom store must implement every callback in `Attesto.CodeStore`; consult
attesto's custom-store upgrade guide for the complete mapping. Its migration
must also be additive, retain the previous writer's columns and semantics, share
atomic claims and replay markers, and document any old-sweeper retention limit during overlap.
Removal of old columns belongs to a later release.
