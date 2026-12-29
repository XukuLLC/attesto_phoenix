# Telemetry, events and error logs

A host observes the server three ways: `:telemetry` spans around the core
endpoints, neutral events delivered to its `:event_sink` (or `:on_event`), and
`Logger.error` calls with fixed messages.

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

One further event,
`[:attesto_phoenix, :client_authentication, :legacy_assertion_audience]`,
reports a successful client assertion whose audience is not the issuer; see
[Client authentication](client_authentication.md#client-assertion-audience).

## Events

`AttestoPhoenix.Event` structs reach the host through `:event_sink` or
`:on_event`. `AttestoPhoenix.Plug.Authenticate` emits `:auth_succeeded` and
`:auth_denied`. `:authorization_failed` is emitted once for every refused
authorization request, consent denial and the parameter checks included, and
its `:result` is always the OAuth error code as a string.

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
