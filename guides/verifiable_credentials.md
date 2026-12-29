# Verifiable credentials (OpenID4VCI and OpenID4VP)

`attesto_phoenix` mounts the HTTP surface for the OpenID4VCI **issuer** and
OpenID4VP **verifier** roles behind an EUDI-wallet-facing service, supporting the
[HAIP 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0.html)
profile. The protocol logic and cryptography live in
[`attesto`](https://hexdocs.pm/attesto) (SD-JWT VC + mdoc + jwt_vc_json
issue/verify, DCQL, Token Status List, SIOPv2, OpenID Federation); these routes
wire it to Phoenix. All paths derive from configurable `Config` tails (nothing
hardcoded) and mount only behind their feature flag:

```elixir
attesto_routes(
  credential_issuance: true,   # OID4VCI issuer
  presentation: true,          # OID4VP verifier
  status_list: true,           # Token Status List revocation
  federation: true             # OpenID Federation entity configuration
)
```

## Credential issuance (OpenID4VCI)

`credential_issuance: true` mounts the issuer endpoints:

- `GET  /.well-known/openid-credential-issuer` — Credential Issuer Metadata.
- `POST /oauth/nonce` — the `c_nonce` endpoint (public, OID4VCI §7).
- `POST /oauth/credential` — the credential endpoint. Access-token protected;
  checks the token's bound `credential_configuration_ids`, verifies the holder
  key proof(s) (with `c_nonce` freshness), and issues a credential — **SD-JWT VC,
  ISO mdoc (`mso_mdoc`), or `jwt_vc_json`**, dispatched by the credential
  configuration's `format` — bound to the holder key. Batch `proofs` supported.
  Issuance runs through the host `:build_credential` callback.
- `GET  /oauth/credential_offer/:id` — by-reference credential offer retrieval
  (the `credential_offer_uri` a wallet dereferences).
- `POST /oauth/deferred_credential` — deferred issuance (OID4VCI §9);
  token-protected, driven by the `:build_deferred_credential` callback, which
  returns `issuance_pending` until the credential is ready. Once ready, the
  callback returns `%{credential_configuration_id: id, holder_jwk: public_jwk,
  credential: credential_result}`. The host must persist `id` and the verified
  holder public key with the transaction when the original Credential request
  is deferred. The library validates that state and issues an SD-JWT VC, JWT VC,
  or mdoc through the same holder-binding path as immediate issuance. Legacy
  callback results containing only credential claims are rejected.
- Grants on `POST /oauth/token`: the **pre-authorized_code** grant is added
  automatically when a `:pre_authorized_code_store` is configured and
  `:grant_types_supported` is `nil`; an explicit catalog must include
  `urn:ietf:params:oauth:grant-type:pre-authorized_code`. The ordinary
  **authorization_code** flow issues credentials when the request carries
  `openid_credential` `authorization_details`.

### Scope policy and consent for `authorization_details`

A request that names a credential configuration in `authorization_details` is
checked against your scope policies for that configuration's own `scope`: a
host `:authorize_scope` (or `:scope_policy`) and `:authorize_subject_scope` are
each called with that single scope, and a refusal is answered with
`invalid_authorization_details`. The client's policy is asked again at the token
endpoint. A configuration without a `scope`, such as one meant only for
issuer-initiated offers, has no policy to ask, so your `:consent` callback
decides: read `request.authorization_details` there and deny what the client may
not have. These requests always require a `:consent` callback, for confidential
clients too.

### Refresh

Refresh retains the credential permissions granted by the issuer. Scope-based
permissions follow the scope of each refreshed access token; explicit
`authorization_details` permissions remain separate. A refresh request can
select a subset of its granted scope and credential configurations for that
access token, and requests for additional configurations are rejected before
rotation. The rotated refresh token keeps the full grant, so a later refresh
can obtain the full scope and every granted configuration again. Internal
permission provenance stays in grant storage.

### Requirements

Requires: `:build_credential`, `:credential_configurations_supported`, a
`:pre_authorized_code_store` and `:c_nonce_store`, the `:credential_offer_store`
(for by-reference offers), and the `:keystore` (issuer signing key).

For `mso_mdoc`, the result from `:build_credential` or
`:build_deferred_credential` must include an integer `:valid_until` strictly
after `:valid_from`. A missing value is rejected rather than producing an mdoc
that expires at issuance.

### Wallet attestation

A wallet may also authenticate to the token endpoint with a **Client Attestation
JWT + PoP** (`attest_jwt_client_auth`, the `OAuth-Client-Attestation` /
`-PoP` headers) when `:trusted_wallet_provider_jwks` is configured — advertised
in `token_endpoint_auth_methods_supported`.

## Presentation (OpenID4VP)

`presentation: true` mounts the verifier endpoints:

- `GET  /oauth/presentation_request/:id` — serves the signed request object
  (`application/oauth-authz-req+jwt`) for redirects, or a JSON `protocol` / `data`
  descriptor for a DC API session.
- `POST /oauth/presentation_response` — the `direct_post` (and encrypted
  `direct_post.jwt`) response endpoint; verifies the `vp_token` against the
  session's bound nonce/audience (single-use, uniform error). SD-JWT VC and
  mdoc presentations both verify.
- `POST /oauth/presentation_response/:id` — accepts the encrypted DC API response
  posted by the page and returns a single-use `response_code`.

The host drives it through `AttestoPhoenix.Verifier`: `create_presentation_request/2`
builds + signs the request object (optionally with an `x509_san_dns` client-id +
`x5c`), and `presentation_result/2` polls the verified claims. Requires a
`:presentation_session_store`, `:verifier_client_id` (or the x509 config), and
the `:keystore`. Request-object signatures keep using that main keystore and
derive their `alg` from its configured key. Encrypted responses use a fresh
P-256 recipient key stored with each session; request signing is independent
of response encryption.

### Trusting credential issuers through X.509

To trust credential issuers through X.509, add these options to the host's
`AttestoPhoenix.Config`:

```elixir
verifier_trusted_certificates: [File.read!("priv/issuer-root.der")],
verifier_certificate_trust: {MyApp.IssuerPolicy, :allow_chain}, # optional
verifier_haip: true # default
```

`:verifier_trusted_certificates` is a non-empty list of DER certificates;
PEM is not accepted, matching `:verifier_x5c`. Malformed anchors, callbacks,
and non-boolean HAIP values are rejected at boot. Every certificate in the
selected path, including the anchor, must use a supported key and signature
and contain each extension OID at most once. RSA keys require at least 2048
bits. A leaf with `cA` set to `TRUE` is eligible only as the selected anchor
(RFC 5280). See `Attesto.X509.verify/2` for the supported keys and signatures.
The optional policy accepts the validated leaf-first DER chain and returns `:ok` or
`{:error, reason}`. Functions, `{module, function}`, and
`{module, function, extra_args}` are supported. The policy is passed at
verification time and is never stored in a presentation session.

With anchors configured, omit `:issuer_trust` when calling
`Verifier.create_presentation_request/2`. The session stores
`{:trusted_certificates, anchors}`. Core 2.17.0 validates SD-JWT VC `x5c`
chains and binds the leaf to `iss` using its SAN policy; mdoc issuerAuth
`x5chain` is validated with purpose `:mdoc_issuer`. The policy can further
restrict a valid chain but cannot make an invalid chain trusted. Certificate
failures return the existing uniform `invalid_request` response, leave the
session pending, and never retry with issuer keys.

`:verifier_haip` is forwarded as `:haip` and defaults to `true`: self-signed
leaves and chains containing the trust anchor are refused (HAIP 1.0 §6.1.1).
Setting it to `false` retains path validation (RFC 5280 §6), issuer binding,
and the host policy.

Without anchors, existing per-request `:issuer_trust` continues to accept
`{:issuer_jwks, keys}` or `{:resolve_issuer, callback}`. Hosts may also set
`:verifier_issuer_trust` as a default using either tuple; configured resolvers
support the same callback forms as the certificate policy. Setting that
default together with anchors is rejected at boot. Supplying per-request
issuer trust when anchors are configured returns
`{:error, :conflicting_issuer_trust}` before creating a session.

The verifier's own `:verifier_x5c` chain identifies the **request signer** to
the wallet. It is separate from **issuer trust anchors** and does not grant
trust to credentials signed by that certificate or its issuer.

### Digital Credentials API presentations

Add a trusted page origin to the host's existing configuration:

```elixir
verifier_dc_api_origin: "https://verifier.example",
presentation_response_mode: "dc_api.jwt",
verifier_accepted_algs: ["ES256", "ES384", "ES512"] # optional issuer policy
```

`presentation_response_mode` still defaults to `"direct_post"`. A host can
instead select `response_mode: "dc_api.jwt"` on an individual
`Verifier.create_presentation_request/2` call. The origin must already be
configured in either case. HAIP requires `dc_api.jwt`, and the W3C Working
Draft specifies the corresponding request and response validation rules.
[HAIP 1.0 §5.2](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5.2),
[W3C Digital Credentials API Working Draft §6.5](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#validate-request-data),
[§6.6](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#validate-response-data).

Signed requests keep the host's verifier identity and signing key. For HAIP's
`x509_hash` identity ([§5](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-5)),
configure `verifier_client_id_scheme: "x509_hash"` and the verifier's leaf-first
DER `verifier_x5c` chain matching that key.

Set `:verifier_dc_api_origin` to the origin of the document that calls
`navigator.credentials.get`. For a cross-origin iframe, use the embedded
document's origin. The origin is validated at boot as an exact HTTPS origin,
including a non-default port if needed. Paths, trailing slashes, credentials,
queries, fragments, and explicit port 443 are refused. Never construct this
setting from `Origin`, `Host`, forwarded headers, parameters, or wallet data.
For multiple page origins, use one separately validated Config per origin,
chosen by trusted host configuration. Each session binds to one origin.
[W3C Digital Credentials API Working Draft, document origin](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#dfn-document-origin).

[OpenID4VP 1.0 §A.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.2)
defines signed-request `expected_origins` as “A non-empty array of strings”.
The signed request contains the configured origin in that array, records
`response_mode: dc_api.jwt`, and omits `state` and `response_uri`. The stored
request records the session's flow; response parameters cannot change it.
DC API responses use the origin audience (“prefixed with `origin:`” in
[§A.4](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.4)).
Phoenix passes the unprefixed stored origin as core `:dc_api_origin` for mdoc
[§B.2.6.2](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-b.2.6.2).

Create a session with the configured issuer trust:

```elixir
query = Attesto.PresentationRequest.dcql_query(%{
  credentials: [%{
    id: "identity",
    format: "mso_mdoc",
    meta: %{doctype_value: "org.iso.18013.5.1.mDL"}
  }]
})

{:ok, presentation} = AttestoPhoenix.Verifier.create_presentation_request(config, %{
  dcql_query: query,
  expected_query_ids: ["identity"],
  response_mode: "dc_api.jwt"
})
```

Persist `presentation.id` in the initiating browser session. Send the page
`presentation.dc_api_request` and `presentation.response_uri`. The former is
`%{"protocol" => "openid4vp-v1-signed", "data" => %{"request" => signed_jwt}}`,
using [§A.1 and §A.3.2.1](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#section-a.3.2.1).
The page can also GET `presentation.request_uri` to retrieve that descriptor.
The returned `response_uri` is a local submission URL, not a request claim
sent to the wallet.

The page invokes the API from a user action. In this example, `presentation`
is the JSON returned by the host's creation action and `csrfToken` comes from
its browser session:

```javascript
button.addEventListener("click", async () => {
  try {
    const credential = await navigator.credentials.get({
      digital: { requests: [presentation.dc_api_request] }
    });
    if (!credential || credential.data.error) {
      showPresentationError();
      return;
    }
    const response = await fetch(presentation.response_uri, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken
      },
      body: JSON.stringify(credential.data)
    });
    if (!response.ok) throw new Error("Presentation verification failed");
    const { response_code } = await response.json();
    await completePresentation(response_code); // host's browser completion action
  } catch {
    showPresentationError(); // includes cancellation or unavailable platform support
  }
});
```

The browser call follows [W3C Digital Credentials §2.3](https://www.w3.org/TR/2026/WD-digital-credentials-20261105/#requesting-a-digital-credential).
The wallet returns its response to the page through `DigitalCredential.data`;
for this mode the object contains `response`, a compact JWE. Post that data
object, not the whole credential. No wallet redirect or wallet-provided
`state` is required. Phoenix checks the URL's session id against the JWE `kid`,
uses the existing `direct_post.jwt` decryption and envelope checks, and rejects
submissions to the wrong flow's endpoint.

The host must bind creation, submission, and result consumption to the same
browser session and protect its browser actions against CSRF. The macro does
not install browser-session or CSRF plugs; the header in the example requires
host enforcement. A host controller can check its stored presentation id and
call `Verifier.complete_dc_api_response(config, id, credential_data)` directly,
then consume the returned code with `Verifier.presentation_result/2`. The
built-in POST controller returns `%{"response_code" => code}`; its result is
available once through the same API. Invalid submissions leave the session
pending; successful submissions complete atomically.

`:verifier_accepted_algs` is forwarded as core `:accepted_algs`. With this
setting omitted (`nil`), mdoc issuers remain ES256-only and SD-JWT keeps its
existing policy. An explicit list controls credential issuer signatures in
both flows; `[]` rejects every issuer algorithm. ES384 requires P-384 and
ES512 requires P-521. The request advertises the configured mdoc COSE values
(-7, -35, -36). SD-JWT retains core's FAPI policy; device authentication stays
ES256. [HAIP 1.0 §7](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html#section-7)
requires ES256 support “at a minimum” and permits additional ecosystem suites.
This flow support does not claim complete HAIP or ISO reader conformance.

## Token Status List

`status_list: true` mounts `GET /oauth/statuslist/:id`, serving a signed
`statuslist+jwt` built from the `:status_list_store`. Issued credentials
reference it as their revocation target.

## OpenID Federation

`federation: true` mounts `GET /.well-known/openid-federation`, serving the
signed OpenID Federation Entity Configuration
(`application/entity-statement+jwt`) built from `:federation_authority_hints`
and `:federation_entity_metadata`. A federation resolver starts its trust
chain from this document.

## Certified configuration

The certified credential deployment uses `attesto` **2.2.2**,
`attesto_phoenix` **3.5.1**, and `attesto_client` **2.6.1** (certified
`2026-10-06`). Its OpenID4VCI 1.0 + HAIP 1.0 issuer coverage includes SD-JWT VC
and ISO mdoc, with both wallet-initiated and issuer-initiated authorization
code flows. Its OpenID4VP 1.0 + HAIP 1.0 verifier coverage includes both
formats with `direct_post.jwt` responses.
