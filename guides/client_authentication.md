# Client authentication and sender-constrained tokens

This guide covers how the token, PAR, revocation and introspection endpoints
authenticate clients, how mTLS certificates reach the application, the DPoP
and mTLS sender-constraint policies, signed request objects and JARM, and how
those settings combine into a FAPI 2.0 deployment.

## Authentication methods

The token, PAR, and revocation endpoints resolve clients through
`:load_client`, enforce each client's registered method through
`:client_auth_method`, and verify secrets through `:verify_client_secret` when
that method uses one. Registered public clients use `none` and identify
themselves with `client_id`; confidential clients must present their
registered method.

`:token_endpoint_auth_methods_supported` is an exact allowlist. When it is
`nil` the methods are `client_secret_basic`, `client_secret_post`,
`private_key_jwt`, and `none`. Any non-`nil` list, including `[]`, is used as
given, except that `attest_jwt_client_auth` is added only when trusted Wallet
Provider keys are configured.

- `private_key_jwt` is accepted when `:client_jwks` is wired.
- RFC 8705 `tls_client_auth` and `self_signed_tls_client_auth` are accepted
  when `:client_mtls_metadata` is wired and the method is listed in
  `:token_endpoint_auth_methods_supported`. They are never implicit. The
  self-signed method also uses `:client_jwks`. `:client_mtls_metadata` returns
  `nil` only for a client without an mTLS authentication registration; lookup
  errors and malformed results fail client authentication closed. PKI
  authentication also requires `:client_certificate_chain_validated?` to
  return `true`.
- `attest_jwt_client_auth` (Client Attestation JWT + PoP) is accepted when
  `:trusted_wallet_provider_jwks` is configured. See
  [Verifiable credentials](verifiable_credentials.md).

The PAR endpoint applies the token endpoint's client-authentication rules,
then stores the authorization request behind a one-time `request_uri`.
Public-client requests remain subject to PKCE, redirect URI, and
stored-request binding checks.

`:verify_dummy_client_secret` is required with client-secret methods. It runs
when the presented client is unknown, so an unknown client and a wrong secret
take similar time. If it fails, the server
logs that unknown clients are distinguishable by timing.

## Client certificates behind a TLS terminator

Direct mTLS adapters expose the authenticated certificate through peer data.
Behind a TLS terminator, configure `:forwarded_cert_der` plus
`:trusted_proxies`.

A forwarded certificate is read only through `:forwarded_cert_der` from an
adapter-reported immediate socket peer in `:trusted_proxies`; public requests
cannot make an XFCC-style header authoritative, even if middleware rewrites
`conn.remote_ip` from a forwarded header. Standard scheme/host/port rewrites
are likewise ignored for an untrusted socket peer when deriving HTTPS. For a
trusted proxy, Attesto reads the right-most scheme, host, and port token
supplied by the nearest trusted hop. The deprecated `:cert_der` callback is
subject to the same gate, so header-based deployments fail closed until they
configure their proxy allowlist.

The TLS terminator must delete any client-supplied certificate header and
replace it only from a successful client-certificate handshake; the
application listener should be network-isolated so only the configured trusted
terminators can reach it. TLS passthrough and direct peer certificates avoid
this header boundary and are preferred when the deployment permits them.

DPoP `htu` for the bundled token, PAR, and device authorization endpoints
comes from their configured public URL, or from an exact configured RFC 8705
mTLS endpoint alias (`:mtls_endpoint_aliases`) when the request arrives on
that alias, so an arbitrary request `Host` cannot redefine it. Protected
resources, including the bundled UserInfo and credential endpoints, take it
from `:resource_origin`; see
[Protecting resources](protecting_resources.md#dpop-target-uri).

## Signing algorithms for client assertions

RSA client assertions require a modulus of at least 2048 bits under every
algorithm policy (RFC 7518 §3.3). When `:client_auth_signing_algs` is omitted,
client assertions use Attesto's FAPI allowlist. Under FAPI, legacy `EdDSA`
requires an Ed25519 key.
The default discovery metadata includes both legacy `EdDSA` and RFC 9864's
exact `Ed25519` identifier. Supplying an explicit algorithm list selects a
non-FAPI policy for compatibility; pair a narrowed FAPI list with
`client_auth_enforce_fapi_alg_policy: true`. An
enforced list must be a subset of `Attesto.SigningAlg.fapi_algs/0`; invalid or
incoherent lists fail when the server configuration is built rather than being
advertised and rejected only at request time.

## Client assertion audience

`:client_assertion_audiences` controls accepted `private_key_jwt` audiences
at the token and backchannel authentication endpoints. It defaults to the
issuer identifier alone (RFC 10070 §4, which updates RFC 7523), the value PAR,
introspection, device authorization and revocation also require. The token
endpoint URL is not accepted by default: it is the value the 2025
audience-injection attack (CVE-2025-27370, CVE-2025-27371) relies on, where a
malicious authorization server republishes this server's token endpoint as its
own and replays the assertion a shared-key client signs for it. A client that
sends the token endpoint URL fails with `invalid_client`. A deployment whose
clients still send an endpoint URL, or a FAPI-CIBA test plan that does, can
list it explicitly as a temporary, nonconforming compatibility mode:

```elixir
client_assertion_audiences: fn config ->
  [
    config.issuer,
    AttestoPhoenix.Config.token_endpoint_url(config),
    AttestoPhoenix.Config.backchannel_authentication_endpoint_url(config)
  ]
end
```

Successful assertions with a non-issuer audience emit
`[:attesto_phoenix, :client_authentication, :legacy_assertion_audience]` with
neutral method metadata so a host can measure migration progress and remove
the extra values. RFC 10070 requires the authorization-server issuer as the
sole audience for JWT client authentication. The option
stays, off by default, because CIBA Core §7.1 requires an OP to accept its
token and backchannel authentication endpoint URLs and FAPI-CIBA certification
exercises that.

## Requiring DPoP for every token

`dpop_bound_access_tokens_required` implements the experimental AS-wide policy
from draft-ietf-oauth-as-metadata-dpop-required-00.

When `dpop_bound_access_tokens_required: true`, every token request must carry
a valid DPoP proof, every issued access token is DPoP-bound, and RFC 8414/OIDC
metadata advertises `dpop_bound_access_tokens_required: true`. Protected
resources using the same configuration also refuse Bearer presentation and
return an algorithm-bearing DPoP challenge. The option is off by default and
explicitly experimental because the individual Internet-Draft can change.
Enabling it also makes PKCE mandatory for authorization-code clients. Existing
unbound confidential-client refresh tokens remain redeemable only when the
refresh request supplies a valid DPoP proof; the newly issued access token is
bound to that proof. Public-client refresh-token families that were already
bound to a DPoP key retain their existing key-binding checks. Existing unbound
public-client refresh tokens cannot be refreshed once this policy is enabled:
a refresh request without a DPoP proof is refused with `invalid_request` (DPoP
proof missing), and a refresh request with a DPoP proof is refused with
`invalid_grant` because the stored token has no `dpop_jkt` and an unbound
public-client refresh token is never bound to whichever key presents it;
affected users re-authorize.

Do not combine the server-wide DPoP requirement with a per-client mTLS-bound
token requirement: a token carries one sender constraint, so the token endpoint
returns `invalid_client` for that contradictory client policy. The discovery
documents consequently omit `tls_client_certificate_bound_access_tokens` when
the server-wide DPoP requirement is enabled, even if mTLS client authentication
remains available. At protected resources, a client certificate accompanying a
valid DPoP-bound token is rejected by default; set the route-level core option
`allow_ambient_mtls: true` only when the TLS listener unavoidably supplies an
ambient certificate and the resource intentionally accepts that combination.

## Introspection authorization

Token introspection releases an active response only to a caller entitled to
the token. Without `:introspection_authorize`, that is the client the token
was issued to or a client named in the token's `aud`; every other
authenticated caller gets `{"active": false}` (RFC 7662 §2.2). A protected
resource that introspects tokens audienced to a resource identifier other than
its `client_id` needs a policy that maps the caller to the resources it serves:

```elixir
introspection_authorize: fn caller_client_id, response ->
  audiences = List.wrap(response["aud"])
  Enum.any?(MyApp.Resources.served_by(caller_client_id), &(&1 in audiences))
end
```

## Signed request objects and JARM

When `:request_object_policy` is configured, signed request objects are verified
at PAR submission and re-verified at `/authorize`; verified request-object
parameters are authoritative over unsigned request body/query values. Set
`Attesto.RequestObject.Policy.fapi_message_signing/0` to enforce the FAPI 2.0
Message Signing JAR profile. RSA request-object signatures require a modulus of
at least 2048 bits under every policy. An explicit `accepted_algs` list selects
a non-FAPI policy unless `enforce_fapi_alg_policy` is `true`. The named FAPI
policy sets it to `true`, so narrowing its `accepted_algs` list retains FAPI's
algorithm and Edwards-curve restrictions.

The authorization endpoint also emits JARM responses when the validated request
uses `response_mode=jwt`, `query.jwt`, `fragment.jwt`, or `form_post.jwt`.
Discovery advertises the supported response modes and the server signing
algorithms used for authorization response JWTs.

## FAPI 2.0

The route plumbing is profile-neutral. A permissive standards-compliant OAuth
deployment can admit PKCE-bound public clients and select its supported grants.
A FAPI 2.0 Security Profile deployment coordinates policy settings and
callbacks that require PAR, PKCE, asymmetric confidential-client
authentication, sender-constrained access tokens, and the applicable algorithm
constraints. The optional Message Signing profile adds signed request-object
enforcement and JARM; `Attesto.RequestObject.Policy.fapi_message_signing/0`
provides the request-object policy for that profile. These are coordinated
settings rather than a single profile switch, and they use the same token,
authorization, PAR, discovery, DPoP, and mTLS implementations.

In a clustered FAPI deployment, set
`par_store: AttestoPhoenix.Store.EctoPARStore`; the default PAR store is
single-node. See [Database, sweeper and clustering](database.md#clustering).
