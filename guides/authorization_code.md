# Authorization-code hooks

Three optional hooks act on the authorization-code grant: a signed claim that
identifies the grant an access token descends from, a callback that wraps code
redemption in a host transaction, and host-private state carried from the
authorization endpoint to that callback.

## Authorization-grant identity claim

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

## Transactional authorization-code completion

`:authorization_code_completion` wraps the whole tail of an authorization-code
redemption (principal construction, host ID-token claim construction, access-
and ID-token minting, optional logout-session recording, access-token `jti`
recording, optional generation-0 refresh issuance, and code finalization) in
one synchronous callback, so a host can serialize it with its own database
transaction.

The hook covers the initial authorization-code redemption only. Scope policy
and resource-indicator resolution have already completed before it runs.
Refresh, device-code, CIBA, pre-authorized-code, JWT-bearer,
client-credentials, and token-exchange grants all bypass it. It is not a
per-request reauthorization hook for a resource server or MCP server; enforce
request-time policy where the access token is used.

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

## Host-private authorization state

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
token-exchange input, and it is never surfaced as an OIDC claim. The existing
`claims` column carries it, so the feature adds **no column migration**.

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
skipped. A node running a release that predates this feature has no such
refusal branch, so it redeems a code carrying private context and completes
normally. Deploy every token-endpoint node before enabling the hook.

A persisted reserved value that is missing, malformed, or no longer portable is
an invalid authorization grant and returns `invalid_grant`. That differs
intentionally from the missing-callback configuration fault above, which uses a
generic `invalid_request` response to avoid prompting a client to restart the
grant.
