# Post-quantum deployment (ML-DSA)

`AttestoPhoenix` supports explicit opt-in RFC 9964 ML-DSA access-token issuance
and verification on top of `attesto >= 2.43.0`, while keeping classical defaults
and client-facing artifacts unchanged unless explicitly configured.

For key generation (`mix attesto.mldsa.generate`), runtime inventory
(`mix attesto.crypto.audit`), TLS 1.3 hybrid groups, and compliance lanes, see
the core
[`attesto` post-quantum deployment guide](https://github.com/XukuLLC/attesto/blob/main/guides/post_quantum.md).

Run the endpoint and outbound clients on a patched OTP 29 runtime and prefer
the RFC 10024 `X25519MLKEM768` TLS group where all required infrastructure has
been tested. Registered ML-DSA signing and RFC 9881 certificate handling come
from `attesto` and remain opt-in; the FAPI 2.0 allowlist is unchanged.

For an RFC 9964 authorization-server lane, configure
`access_token_keystore: Attesto.Keystore.StaticAKP` and
`post_quantum_signatures: true` in `AttestoPhoenix.Config`, and leave
`keystore` on the registered classical key. Do not switch access-token signing
before resource servers have refreshed the overlapping JWKS; the
[four-phase rollout](#four-phase-rollout) gives the order.

## What stays classical by default

- **General `:keystore` remains classical.** ID tokens, JARM authorization
  responses, logout tokens, signed UserInfo responses, and RFC 9701 signed
  introspection responses continue to be signed with the classical `:keystore`.
- **OAuth and OIDC discovery stay classical.** Even while `:keystore` publishes
  an overlap ML-DSA public key through `verification_jwks/0` during Phase 1,
  `id_token_signing_alg_values_supported`,
  `userinfo_signing_alg_values_supported`,
  `authorization_signing_alg_values_supported`,
  `introspection_signing_alg_values_supported`, and
  `dpop_signing_alg_values_supported` continue to advertise only classical
  algorithms.
- **Verification fails closed by default.** Leaving
  `post_quantum_signatures: false` (the default) rejects ML-DSA access tokens
  and ML-DSA DPoP proofs across `AttestoPhoenix.Plug.Authenticate`,
  `TokenController`, `PARController`, and `DeviceAuthorizationController`.
- **FAPI 2.0 and encrypted JOSE are unchanged.** FAPI client authentication,
  request objects, OID4VC credentials, and JWE encryption keep their
  standardized classical algorithms.

## Configuration options

`AttestoPhoenix.Config` exposes two opt-in options that forward to
`Attesto.Config`:

- `:access_token_keystore` — dedicated `Attesto.Keystore` (for example
  `Attesto.Keystore.StaticAKP`) used for access-token signing and verification.
  When omitted or `nil`, access tokens use `:keystore`. Must be distinct from
  `:credential_encryption_keystore` and must not share keys with it.
- `:post_quantum_signatures` — boolean (default `false`). When `true`, enables
  RFC 9964 ML-DSA access-token verification and ML-DSA DPoP proof verification at
  token, PAR, device-authorization, and protected-resource endpoints.

`AttestoPhoenix.Controller.JWKSController` publishes the deduplicated public
keys from both `:keystore` and `:access_token_keystore` via
`Attesto.JWKS.from_config/1`, omitting private members (`"priv"`).

## Four-phase rollout

Use four reversible deployment phases so every resource server and cached JWKS
document transitions without rejecting live tokens.

### 1. Publish

Keep `:keystore` on the classical signing key and add the incoming ML-DSA public
JWK to `verification_jwks`. Leave `:access_token_keystore` unset and
`post_quantum_signatures: false`.

```elixir
config :attesto, Attesto.Keystore.Static,
  signing_pem: rsa_private_pem,
  verification_pems: [rsa_public_pem],
  verification_jwks: [mldsa_public_jwk]

config :my_app, AttestoPhoenix.Config,
  keystore: Attesto.Keystore.Static
```

Verify that `/.well-known/jwks.json` publishes both the classical key and the
public `AKP` key (without `"priv"`), while
`/.well-known/oauth-authorization-server` and
`/.well-known/openid-configuration` continue advertising only classical signing
algorithms. Wait until every resource server has refreshed the JWKS.

### 2. Verify

Enable `post_quantum_signatures: true` on the authorization server and resource
servers once all verifiers run on OTP 28.5 or later linked to OpenSSL 3.5 or
later and have refreshed the overlapping JWKS:

```elixir
config :my_app, AttestoPhoenix.Config,
  keystore: Attesto.Keystore.Static,
  post_quantum_signatures: true
```

Access tokens are still signed classically, and verifiers are now ready to
accept ML-DSA access tokens and ML-DSA DPoP proofs.

### 3. Sign

Configure `Attesto.Keystore.StaticAKP` as `:access_token_keystore` while
retaining the outgoing classical public PEM in `verification_pems`. Keep
`:keystore` on the classical server key so ID tokens, JARM, logout tokens,
signed UserInfo, and signed introspection stay classical:

```elixir
config :attesto, Attesto.Keystore.StaticAKP,
  signing_jwk: mldsa_private_jwk,
  verification_jwks: [mldsa_public_jwk],
  verification_pems: [rsa_public_pem]

config :my_app, AttestoPhoenix.Config,
  keystore: MyApp.ClassicalServerKeystore,
  access_token_keystore: Attesto.Keystore.StaticAKP,
  post_quantum_signatures: true
```

Both outgoing classical access tokens and newly minted ML-DSA access tokens
verify cleanly through `AttestoPhoenix.Plug.Authenticate`,
`UserinfoController`, and `IntrospectionController` during the overlap window.

### 4. Retire

Remove the outgoing classical `verification_pems` entry from
`Attesto.Keystore.StaticAKP` only after the maximum access-token lifetime,
clock-skew allowance, JWKS cache TTL, and rollback window have elapsed. Keep
`:keystore` classical for client-facing OIDC/JARM/introspection artifacts.
