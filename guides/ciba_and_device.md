# CIBA and device authorization

Both flows let a user approve on a different device from the one that receives
the tokens. Both are off by default and each has a route flag and a config
switch.

## Backchannel authentication (CIBA)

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

## Device Authorization Grant (RFC 8628)

For **sign-in on input-constrained devices** — a smart TV, a CLI, an IoT box with
no browser or keyboard — mount the device grant with `attesto_routes(device:
true)` and enable `device_authorization: [enabled: true]`. With an explicit
`grant_types_supported` list, also include
`urn:ietf:params:oauth:grant-type:device_code`; only an unset catalog adds it
automatically. `POST /oauth/device_authorization` returns a `device_code` and a short
human-typable `user_code`; the user enters that code on a second device at the
verification page (`/oauth/device_verification`), while the device polls the
token endpoint with the `device_code` until the user approves.

Replaying an already-consumed `device_code` at the token endpoint fails with
`invalid_grant` and revokes nothing from the first redemption (RFC 8628 defines
no counterpart to RFC 6749 §4.1.2's authorization-code replay revocation). The
presenter still passes client authentication and any bound DPoP proof key check,
and refresh-token rotation reuse detection still protects any issued refresh
family.

## Scope ceiling for the approving user

`:authorize_subject_scope` applies to both flows. For the device grant,
`subject` is the map from `:authenticate_device_user`; the verification page
shows the narrowed scope and approval grants no more than it. For CIBA it runs
before the request is stored, and `subject` is only `%{subject: sub}`. See
[Configuration](configuration.md#scope-and-subject-policy).

## Cross-device consent phishing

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
