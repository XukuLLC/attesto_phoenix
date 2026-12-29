# Dynamic client registration

The bundled RFC 7591 registration endpoint and RFC 7592 management endpoints
are disabled by default. Enable them with `registration_enabled: true`, a
`:registration` module implementing `AttestoPhoenix.RegistrationStore` (or the
flat registration callbacks), and `attesto_routes(registration: true)`.

## Admission control

The registration endpoint accepts unauthenticated requests when enabled. Put
deployment admission controls such as an initial access token, rate limits, or
an allowlist in the host pipeline before the controller.

## Routes

`registration: true` mounts `POST /oauth/register` and the RFC 7592 client
configuration endpoint at `/oauth/register/:client_id` (read, update and
delete). To offer registration and deletion without read or update, mount:

```elixir
attesto_routes(registration: true, registration_read: false, registration_update: false)
```

Read and update are mounted by default with `registration: true`. When mounted
but missing `:client_registration_metadata` or `:update_client`, they return
`405 Method Not Allowed` to an authenticated client, with an empty body and
`Allow` listing the configured, mounted methods for that client resource
(RFC 7592 §2.1, §2.2; RFC 9110 §15.5.6, §10.2.1).

## Grant types a registration may request

A registration may request only the grants in which a resource owner approves
the client: `authorization_code`, `refresh_token`, and the RFC 8628 device
grant, each only if it is in `:grant_types_supported`. A server without device
authorization does not admit the device grant. `client_credentials`,
JWT-bearer, token exchange, and CIBA mint tokens with no resource owner
approving the client, so a host that wants registrants to have them lists them
in `:registration_grant_types`, and does so only behind an admission control:

```elixir
registration_grant_types: ["authorization_code", "refresh_token", "client_credentials"]
```

Enabling registration with the `authorization_code` grant requires a
`:consent` callback. The token endpoint refuses `client_credentials`, token
exchange and JWT bearer to a client whose `:client_grant_types` list does not
name them, so persist the `grant_types` handed to `:register_client` and
return them from `ClientStore.client_grant_types/1`.

An explicit empty `grant_types_supported: []` or
`token_endpoint_auth_methods_supported: []` stays empty; it does not fall back
to the package defaults.

## Registered metadata is untrusted

Registration validation does not make client metadata trusted. Display values
such as `client_name`, `software_id`, `software_version`, and `contacts` are
bounded and checked for valid UTF-8 and control characters, but markup is
preserved. HTML-escape each value for its output context in consent,
administration, and audit interfaces; never mark a registered value as safe
HTML. Unknown members are discarded rather than passed to the client store.
The `software_statement` member is passed through as an opaque value and gains
no trust from registration; a host that relies on it must verify its signature,
issuer, claims, and policy in `register_client/1`.

## `jwks_uri`

An accepted `jwks_uri` has only passed bounded absolute-HTTPS URI validation.
The registration action does not fetch it. If `ClientStore.client_jwks/1` (or
the flat `:client_jwks` callback) resolves the URI later, the host owns that
outbound security boundary: reject redirects, check every DNS result and the
connected address against the deployment's network policy, pin the approved
address for the connection, and bound response bytes, time, and media type.
The SSRF-guarded Client ID Metadata Document fetcher is not automatically used
for an ordinary registered client.

## Logout URIs

The bundled endpoint applies an HTTPS-only profile to
`backchannel_logout_uri`, `frontchannel_logout_uri`, and every
`post_logout_redirect_uris` entry. This is stricter than the OpenID logout
specifications, which permit HTTP for a confidential client when the provider
allows it, and RP-Initiated Logout also permits alternate native-app schemes.
Clients using either compatibility option must migrate their registered logout
callbacks to HTTPS before using this endpoint. Front-channel logout also
requires the same scheme, host, and effective port as a registered redirect
URI.

## CIBA metadata

Registration accepts the `backchannel_endpoint_login_hint_token_types` array
and carries it to the host store. See [CIBA and device authorization](ciba_and_device.md).
