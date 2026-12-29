# Refresh tokens

Refresh tokens rotate on every use. Each token belongs to a family; reuse of a
rotated token revokes the family. This guide covers the retry grace and its
encryption key, expiry, binding, and the host check that can stop a refresh.

## Rotation grace and the successor secret

A client that loses the response to a refresh can retry with the same token
for `refresh_token_rotation_grace_seconds` (default 60) and receive the same
successor. The bundled Ecto refresh store encrypts the retry record it keeps
for that window. Load its key from runtime configuration:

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

The installer writes an idempotent runtime entry that fails at boot in
production when the variable is absent and uses an explicit fallback in
development and test only. A custom refresh store, or
`refresh_token_rotation_grace_seconds: 0`, is valid without the secret.

The grace period trusts whatever binds the refresh family. For a public client
that refreshes without DPoP, that is only its public `client_id`: anyone who
copied the previous refresh token can redeem it within the window, gets the
same successor as the legitimate client, and does not trigger family
revocation until a presentation after the window. Public clients that send
DPoP proofs get key-bound refresh tokens instead, and those using
certificate-bound tokens get refresh tokens bound to the certificate. Where
public clients refresh without DPoP and that exposure matters, use `0` or a
shorter window.

Successor retry state uses an authenticated envelope bound to the parent hash,
family, parent generation, child hash, and fixed retry deadline. Plaintext
successor maps are never accepted from the database.
`AttestoPhoenix.Store.Sweeper` redacts the encrypted successor on the first
scheduled sweep after the retry window has passed; see
[Database, sweeper and clustering](database.md#the-sweeper).

With the Ecto refresh store, grace retries check the family under its rotation
lock, including a configured `:refresh_completion` callback. A refresh racing
revocation can still yield an access token minted immediately before
revocation commits. To serialize host eligibility changes with minting, run
the completion continuation inside the host transaction that checks and locks
the relevant host state, using the same order as revocation. Access tokens
that were already issued are covered by the host's own
expiry, introspection or denylist policy (RFC 7009 §2.1, §2.2).

## Inactivity expiry and fixed family lifetime

`refresh_token_ttl` expires an unused token after the configured interval.
Set `refresh_token_max_lifetime` to additionally bound the entire family's
lifetime from its initial issuance. Each successor and retry retains that
original deadline, including when the configuration later increases either
limit. A fresh authorization creates a fresh family. Existing families without
a persisted deadline retain their inactivity policy.

Custom stores must preserve the optional `family_expires_at` and
`attestation_jkt` context keys and their values through rotation and encrypted
retry recovery.

`refresh_token_expiration_metadata: true` enables the experimental
[refresh-expiration draft03](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-refresh-token-expiration-03):
responses carrying a refresh token also report its actual remaining
`refresh_token_timeout`, and discovery declares `["token_timeout"]` in
`refresh_token_expiration_types_supported`. A family credential deadline does
not establish authorization expiry, so this option does not emit
`authorization_expires_in`.

## Binding

A refresh family is bound to the issuer that created it, and token rotation,
introspection, and revocation fail closed for a family with no issuer binding
or a different one. Issuer bindings stay enforced when issuers share a refresh
store. Families created before issuer binding existed are covered in the
[3.5 issuer migration](upgrade_3_5.md#migrating-a-single-issuer-refresh-store).

A public client that sends DPoP proofs gets key-bound refresh tokens, and one
using certificate-bound tokens gets refresh tokens bound to the certificate.

Attested clients bind each new refresh family to the verified Client Instance
Key from the attestation's `cnf` claim, independently of any DPoP key. The same
instance key is required for rotation and grace retries. An attested family
that does not contain this binding fails closed; revoke it and have the client
authorize again. The original attestation key cannot safely be reconstructed
from a replacement attestation during refresh.

## Live principal and session checks on refresh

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

## Revocation

`POST /oauth/revoke` revokes a refresh token and its family. It does not
revoke access tokens already issued from that family; see
[Protecting resources](protecting_resources.md#access-token-lifetime-and-revocation).
Durable family revocation tombstones are never swept.
