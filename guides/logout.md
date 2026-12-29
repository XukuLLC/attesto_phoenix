# Logout and session management

An ID Token minted for a session records the relying parties to notify, and
the end-session flow fans out to them. This gives single logout across relying
parties and lets a relying party detect a change to the browser session.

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

## Requirements

- `:terminate_session` ends the host's own login session; the end-session
  endpoint logs an error when it is not configured.
- With the bundled `AttestoPhoenix.Store.EctoLogoutSessionStore`,
  `:sweep_interval_ms` must be positive and the supervised
  `AttestoPhoenix.Store.Sweeper` must be running. The sweeper retries due work
  on or after its deadline at the next sweep and verifies the lease columns
  when it starts.
- Failed back-channel deliveries use bounded exponential backoff, configured
  with `logout: [retry_initial_delay_seconds: 30, retry_max_delay_seconds: 3_600]`.
- A custom `Attesto.LogoutSessionStore` must implement `lease_targets/4`,
  `acknowledge_targets/2`, and `release_targets/2`; configuration rejects a
  destructive-take implementation. The store contract does not provide global
  pending-work enumeration, so a custom store also runs its own persistent
  retry scheduler and backoff policy.

## Rendering end-session errors

Set `render_end_session_error: fn conn, error -> ... end` to render logout
errors. The callback receives an `AttestoPhoenix.OAuthError` with library-owned
code, description, and status; request parameters are never copied into it.
Without the callback the endpoint renders its default HTML and JSON responses
(RP-Initiated Logout §4).

## Logout confirmation

A host's logout-confirmation handler can require a same-origin request with
`AttestoPhoenix.Interaction.same_origin_request?/1`.

## Registered logout URIs

The bundled registration endpoint applies an HTTPS-only profile to logout
URIs; see [Dynamic client registration](dynamic_registration.md#logout-uris).
