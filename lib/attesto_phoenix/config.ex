defmodule AttestoPhoenix.Config do
  @moduledoc """
  Configuration for the `attesto_phoenix` authorization-server layer.

  This is the single source of truth consumed by every controller and plug in
  the library. It reads the host's configuration (from a host-chosen
  `otp_app`/config key), validates the required keys, applies neutral defaults,
  and derives the `Attesto.Config` the protocol layer needs.

  Controller actions resolve the already validated request configuration with
  `resolve!/1`, which reads `%AttestoPhoenix.Config{}` from
  `conn.private[:attesto_phoenix_config]`. The zero-argument `resolve!/0`
  remains available for non-request code that intentionally reads the global
  application configuration.

  Build one with `new/1` (from a keyword list or map) or `from_otp_app/2` (to
  read `Application.get_env/2`). Validation raises `ArgumentError` on a missing
  required key so misconfiguration fails fast at boot.

  ## Keys

  ### Required

    * `:issuer` - absolute HTTPS issuer URL (string, with no query or fragment)
      used as the JWT `iss`, the discovery issuer, and the base for endpoint
      URLs. The bundled router's root well-known routes require an origin-only
      issuer; a path-bearing issuer requires standards-derived well-known
      routes mounted by the host. Derived endpoint URLs are resolved against
      the issuer *origin*: an issuer path is not prepended to the resolved
      endpoint paths, so a path-bearing issuer must also set
      `:oauth_path_prefix` (or the per-endpoint path overrides) to advertise
      its endpoints under that path.
    * `:keystore` - module implementing `Attesto.Keystore` providing the
      signing key and the verification keys published via JWKS. Use a static
      keystore or a host KMS/HSM/Vault-backed implementation; per-key `alg`
      metadata is supported by the core keystore behaviour. Must sign with a
      classical algorithm; configure a post-quantum signer on
      `:access_token_keystore` instead.
    * `:access_token_keystore` - optional dedicated access-token keystore;
      defaults to `:keystore`. Configure an AKP keystore here to move access
      tokens to ML-DSA while ID tokens, JARM, logout tokens, and signed
      introspection remain on the general keystore.
    * `:post_quantum_signatures` - boolean (default `false`) explicitly
      enabling RFC 9964 ML-DSA access-token issuance and verification in the
      derived `Attesto.Config`. Configuration preparation rejects a dedicated
      ML-DSA access-token signer while this is false. This does not widen FAPI
      client-signature policy.
    * `:vc_keystore` - the keystore used to sign issued Verifiable Credentials;
      defaults to `:keystore`. Configure a separate EC/ES256 keystore here to
      issue ES256-signed credentials (e.g. for HAIP) while ID tokens keep their
      own signing key.
    * `:verifier_encryption_keystore` - retained for configuration compatibility.
      Presentation requests generate and persist a fresh P-256 recipient key
      per session for both `direct_post.jwt` and `dc_api.jwt`; this setting is
      not used by that path.
    * `:credential_encryption_keystore` - optional `Attesto.Keystore` module
      providing EC P-256 keys (`signing_pem/0` and `verification_pems/0`) for
      OID4VCI Credential Request and Credential Response encryption (§8.2,
      §10, §12.2.4). Must be distinct from, and not share key material with,
      the token-signing `:keystore`. When configured, the issuer metadata
      advertises both `credential_request_encryption` and
      `credential_response_encryption`, decrypts `application/jwt` credential
      and deferred credential requests, and encrypts `application/jwt`
      responses when requested.
    * `:credential_encryption_required` - boolean (default `false`)
      controlling `encryption_required` in the advertised OID4VCI encryption
      metadata and requiring encrypted `application/jwt` requests with
      `credential_response_encryption`. May be `true` only when
      `:credential_encryption_keystore` is configured.
    * `:cors_origins` - which origins receive CORS response headers
      (RFC 10017 §6.3.3.4) from the metadata, JWKS, token, PAR, revocation,
      introspection, registration, UserInfo, credential and verifier
      endpoints. `:*` (the default) sends `Access-Control-Allow-Origin: *`.
      A non-empty list of origins, or a one-arity predicate receiving the
      request `Origin`, echoes a matching origin and adds `Vary: origin`.
      `false` sends no CORS headers. `Access-Control-Allow-Credentials` is
      never sent, and the authorization, device verification, end-session
      and check-session endpoints never receive CORS headers.
    * `:identity_chaining` - keyword options for issuing a JWT authorization
      grant to another authorization server from token exchange
      (RFC 10092). Off by default.
        * `:enabled` - `true` to turn it on.
        * `:allowed_audiences` - the issuer identifiers a grant may be
          minted for. Required when `:enabled` is `true`, unless
          `:authorize_target` is set.
        * `:authorize_target` - optional callback receiving the client, the
          requested target, the requested resources and the subject token's
          claims. Return `:ok`, or `{:ok, target}` to substitute the target;
          any other result refuses the request with `invalid_target`.
        * `:requested_token_types` - the `requested_token_type` values
          accepted, from `urn:ietf:params:oauth:token-type:jwt` (the
          default) and `urn:ietf:params:oauth:token-type:id-jag`. A request
          that omits the parameter and names an allowed audience in
          `audience` or `resource` gets the first.
        * `:assertion_lifetime_seconds` - maximum grant lifetime, default
          `60`; a grant never outlives the subject token.
    * `:repo` - `Ecto.Repo` module used by the Ecto-backed code, refresh,
      nonce, and replay stores.
    * `:load_client` - `(client_id -> {:ok, client} | {:error, :not_found} |
      {:error, :revoked})`. Resolves an OAuth client. The host owns the client
      registry and revocation policy.
    * `:verify_client_secret` - `(client, presented_secret -> boolean)`.
      Constant-time client-secret verification (e.g. via
      `Attesto.SecureCompare`). The host owns secret hashing.
    * `:verify_dummy_client_secret` - `(presented_secret -> boolean)`. Performs
      the same fixed password-hash work as `:verify_client_secret` for an
      unknown, revoked, or wrong-method client, so response time does not reveal
      which clients exist. Its return value is ignored. Required when
      `:token_endpoint_auth_methods_supported` includes `client_secret_basic` or
      `client_secret_post`, as the default does.
    * `:load_principal` - `(subject_id -> {:ok, principal} | {:error,
      :not_found})`. Resolves the subject/principal during protected-resource
      authentication.

  ### Optional callbacks

  Every callback key (required or optional) accepts a function, a
  `{module, function}` tuple, or a `{module, function, extra_args}` tuple. In
  the 3-tuple form, `AttestoPhoenix.Callback.invoke/2` **appends** `extra_args`
  after the per-call arguments (`apply(module, function, call_args ++ extra_args)`).

    * `:client_auth_method` - `(client -> method | {:ok, method})`. Returns the
      client's registered `token_endpoint_auth_method` as a string or atom
      from trusted registry data. Required for host-owned confidential clients.
      The presented method must match
      exactly, including Basic versus POST. Unknown or malformed callback
      results fail authentication; they never fall back to another method.
      Without this callback, confidential clients fail authentication;
      explicitly public clients may use `none`. CIMD clients use their
      validated metadata document's declared method.
    * `:client_auth_method_validation` - `:runtime` (default) or `:boot`.
      The boot policy rejects configuration advertising Basic or POST secret
      authentication without a trusted registered-method callback.
    * `:client_secret_auth_method_policy` - `:strict` (default) or `:observe`.
      Observation permits only Basic/POST transport differences for a client
      registered for one of those secret methods, while emitting mismatch
      telemetry. Key, certificate, attestation, and public-client differences
      remain rejected. Use this temporary policy to measure a migration.
    * `:bind_unbound_refresh_families` - `:reject` (default) or
      `:configured_issuer`. The compatibility policy is an operator assertion
      that the store belongs to exactly one issuer. It uses the configured
      issuer, never a presented token, to migrate legacy unbound families
      during a rolling upgrade. Existing bindings and attestation keys remain
      enforced. Return to `:reject` after legacy token writers are retired.
    * `:authorize_scope` - `(client, requested_scope -> {:ok, granted_scope} |
      {:error, :invalid_scope})`, or the three-argument form
      `(client, requested_scope, resources -> {:ok, granted_scope} |
      {:error, :invalid_scope | :invalid_target})`, which also receives the
      request's resolved RFC 8707 resource indicators and is used when the
      callback has that arity. Resources arrive validated and deduplicated, so
      `resource=R&resource=R` is `[R]`. Validates or narrows requested scope. Defaults
      to requiring every requested scope to appear in the effective
      authorization-server scope catalog. The policy runs at the authorization
      endpoint, after request validation and before the resource owner is
      authenticated, and again at the token endpoint, with the same arguments.
      At the authorization endpoint a refusal is a redirectable `invalid_scope`
      or `invalid_target` (RFC 6749 §4.1.2.1, RFC 8707 §2), under `prompt=none`
      too, and a narrowed scope is what the consent step sees and the code is
      bound to.
    * `:authorize_subject_scope` - `(client, subject, scope, resources ->
      {:ok, narrowed_scope} | {:error, :invalid_scope | :invalid_target})`.
      Optional principal policy, applied after authentication and freshness
      checks on every authorization pass, including resume, before consent.
      `subject` is the authenticated map passed to consent. Scope is the
      effective scope already approved by `:authorize_scope`; resources is
      the resolved list (empty when absent). Resources arrive validated and
      deduplicated, so `resource=R&resource=R` is `[R]`. The result must be a subset,
      even when the effective scope is empty. Consent sees the narrowed scope
      and the authorization code is bound to it. Return `:invalid_target` to
      refuse resources outside the principal's ceiling. This policy does not
      replace token-endpoint `:authorize_scope` checks. It also applies to the
      device grant, on the verification page and again at approval, with the
      map from `:authenticate_device_user`; and to CIBA, before the request is
      stored, with `%{subject: sub}` from `:authenticate_ciba_user`. When a
      request names a credential configuration in `authorization_details`, this
      policy and a host `:authorize_scope` are also asked for that
      configuration's own scope, one scope per call.
    * `:on_event` - `(%AttestoPhoenix.Event{} -> any)`. Audit/telemetry hook.
      No-op by default; the library never stores events itself.
    * `:render_end_session_error` - `(conn, %AttestoPhoenix.OAuthError{} -> conn)`.
      Optional, validated at boot. Renders every non-redirecting end-session
      error (RP-Initiated Logout 1.0 §4). The error contains only the library's
      code, description, and HTTP status, never request parameters. The conn
      still contains untrusted input; do not echo it. Defaults to the existing
      HTML page or JSON response according to Accept.
    * `:render_authorization_error` - `(conn, %AttestoPhoenix.OAuthError{} ->
      conn)`. Optional. Renders every authorization-endpoint error that cannot
      be redirected: an unknown client, a missing, invalid or unregistered
      `redirect_uri`, an unknown or expired `request_uri`, a refused resume, a
      request over plain HTTP, a refused embedded user agent. RFC 6749
      §4.1.2.1 says the server must not redirect in these cases and should
      inform the resource owner, so this page is the only thing the person
      sees. The error carries the OAuth code in `:error`
      (`:invalid_request` or `:invalid_request_uri`), the library's own
      reason text in `:error_description`, and `status: 400`. It carries no
      request parameter: a `client_id`, `redirect_uri` or `state` on such a
      request is untrusted input, and a page that echoes one is how an
      attacker's text or link ends up on the server's origin. They are still
      on `conn`; do not render them. The callback must send the response and
      return the conn. Unset, the library renders its built-in page (HTML
      for a browser, JSON otherwise). If the callback returns anything other
      than a sent conn, the built-in page is rendered and the fault is
      logged.
    * `:send_error` - `(conn, status, body_map -> conn)`. Optional transport
      hook used by `AttestoPhoenix.OAuthError` to serialize OAuth/OIDC errors
      into the host's API envelope while preserving the RFC status, challenge,
      and cache-control semantics. The library halts the connection the hook
      returns; a hook that returns anything other than a `Plug.Conn` raises.
    * `:no_store` - `(conn -> conn)`. Optional transport hook used by
      `AttestoPhoenix.OAuthError` to apply no-store headers.
    * `:www_authenticate` - `(conn, challenge_string -> conn)`. Optional
      transport hook used by `AttestoPhoenix.OAuthError` to write the
      `WWW-Authenticate` challenge header.
    * `:resource_metadata` - absolute HTTPS URL (with no fragment) of this
      resource's protected-resource metadata document (RFC 9728). When set,
      `AttestoPhoenix.Plug.Authenticate` advertises it as a `resource_metadata`
      auth-param on every
      `WWW-Authenticate` challenge it renders (RFC 9728 §5.1), so a client that
      is refused with 401 can discover which authorization server issues tokens
      for this resource. Omitted from the challenge when unset.
    * `:resource_metadata_resolver` - `(conn -> absolute_url | nil)`. Optional
      request-aware override for `:resource_metadata`. When configured, its
      result selects the RFC 9728 metadata URI for that protected-resource
      request; returning `nil` deliberately omits the auth-param. This lets one
      origin serve multiple resource identifiers without pointing every
      challenge at one global document. An invalid callback result is omitted
      rather than advertised. The resolver is consulted once per
      protected-resource request - including requests that authenticate
      successfully, because the selected URI must be in place before
      verification renders any challenge - so it should be fast and total.
      Exceptions raised by the resolver are not rescued and abort the request,
      successful ones included. When unset, the static `:resource_metadata`
      value retains its existing behavior. The callback is trusted configuration:
      return pinned or allowlisted metadata URLs and do not derive their
      authority from request Host, forwarded, query, or header values.
    * `:basic_realm` - realm string for token-endpoint Basic auth challenges.
      Default `"OAuth"`.
    * `:htu` - `(conn -> canonical_url_string)`. Overrides how the DPoP `htu`
      is computed behind proxies, at the bundled endpoints and at every
      protected resource. Defaults to derivation from `:trusted_proxies`, and
      at protected resources to `:resource_origin` when that is set. Mutually
      exclusive with `:resource_origin`. Build it from configured origins, not
      from request headers.
    * `:cert_der` - `(conn -> der_binary | nil)`. Deprecated compatibility alias
      for terminator-provided certificate extraction. It is invoked only when
      the adapter-reported immediate socket peer matches `:trusted_proxies`.
      Migrate header readers to `:forwarded_cert_der`. Direct TLS adapters
      expose the authenticated certificate through `Plug.Conn.get_peer_data/1`
      and need no callback.
    * `:forwarded_cert_der` - `(conn -> der_binary | nil)`. Extracts a client
      certificate forwarded by a TLS terminator. Unlike `:cert_der`, this
      callback is invoked only when the immediate peer matches
      `:trusted_proxies`; an untrusted request can never make its certificate
      header authoritative. The terminator MUST remove any client-supplied
      copy of the header and replace it only after a successful client TLS
      handshake; the application listener SHOULD be network-reachable only
      from those trusted terminators.
    * `:client_certificate_chain_validated?` - `(conn, der -> boolean)`.
      Confirms that the TLS terminator validated the presented certificate's
      PKI chain, validity, and applicable revocation policy. Required for
      `tls_client_auth`; the self-signed method does not use PKI validation.
    * `:client_mtls_metadata` -
      `(client -> map | {:ok, map} | nil | {:error, reason})`. Returns the
      client's RFC 8705 registration metadata, including
      `token_endpoint_auth_method` and exactly one PKI subject field for
      `tls_client_auth`. Return `nil` only when the client has no mTLS
      registration; errors and malformed results fail authentication closed.
      For `self_signed_tls_client_auth`, `:client_jwks` supplies the resolved
      JWK Set.
    * `:register_client` - `(metadata -> {:ok, client} | {:error, reason})`.
      Persists a dynamically registered client. Required only when
      `:registration_enabled`. A refusal reaches the client as follows:
      `{:error, {:unavailable, retry_after_seconds}}`, for a host that limits
      registrations by count or rate, answers `503` with `Retry-After`;
      `{:error, %AttestoPhoenix.OAuthError{}}` with a 4xx status is sent as
      the host built it; any other `{:error, reason}` answers `400
      invalid_client_metadata` (RFC 7591 §3.2.2) and the reason is not sent.
      `:update_client` follows the same rule. The registration response
      describes the client the callback returned when
      `:client_registration_metadata` is configured (see that key); the
      identifier, the plaintext credentials and the management URI always
      come from issuance.
    * `:unregister_client` - `(client -> :ok | {:ok, client} | {:error, reason})`.
      Deletes a dynamically registered client for registration management
      cleanup (RFC 7592). Optional; when unset, DELETE requests to the
      registration management endpoint fail closed.
    * `:client_registration_access_token_hash` - `(client -> String.t() | nil)`.
      Extracts the stored hash of the registration access token issued with a
      dynamic client (RFC 7592). Optional; when unset, every request to the
      registration management endpoint fails closed.
    * `:client_registration_metadata` - `(client -> map)`. Returns the client's
      registered metadata as it was handed to `:register_client` (a
      string-keyed map). Serves `GET` on the registration management endpoint
      (RFC 7592 §2.1) and is the baseline an update is compared with.
      It is also how a registration or update response reports what was
      registered (RFC 7591 §3.2.1): the callback is applied to the client
      `:register_client` or `:update_client` returned, so a host that narrows
      scopes or grant types answers with what it kept. Credential hashes in
      the map are never sent to the client. Optional; when unset, `GET` and
      `PUT` return `405 Method Not Allowed` to an authenticated client, and a
      registration response reports the validated request.
    * `:update_client` - `(client, metadata -> {:ok, client} | {:error,
      reason})`. Replaces a dynamically registered client's metadata after a
      validated `PUT` to the registration management endpoint (RFC 7592
      §2.2). `metadata` is the complete new registration, validated by the
      rules a registration request is, with `client_id` and
      `client_id_issued_at`; the host replaces what it stored and keeps the
      credential hashes. Optional; when unset, an authenticated `PUT` returns
      `405 Method Not Allowed` with the available methods in `Allow`.
    * `:introspection_authorize` - `(caller_client_id, response -> boolean)`.
      Authorizes the authenticated introspection caller against the token being
      introspected (RFC 7662 §4 / RFC 9701 §5). Consulted only for an active
      response; returning anything but `true` (or raising) downgrades the
      response to `%{"active" => false}` so a caller not entitled to the token
      learns nothing about it (FAPI: a regular client querying introspection is
      a leakage risk). `response` is the RFC 7662 member map (carrying `aud`,
      `client_id`, `sub`, `scope`, ...), letting the host match the token's
      audience/scope against the calling protected resource. Optional - when
      unset, a caller may introspect only a token issued to it (`client_id`)
      or naming it in `aud`; every other caller gets `active: false`. Set it
      when a protected resource introspects tokens audienced to a resource
      identifier that is not its `client_id`, for example
      `fn caller, response -> resources_served_by(caller) |> Enum.any?(&(&1 in List.wrap(response["aud"]))) end`.
    * `:resource_indicators` - RFC 8707 resource policy as
      `[allowed_resources: [...], allowed_resources_for: callback,
      default_resources_for: callback]`. Static entries are absolute resource
      URIs. The optional one-argument `:allowed_resources_for` callback
      receives the original OAuth client and returns additional identifiers
      that client may target. The same policy governs issuance, introspection,
      and token-exchange subject-token verification.

      The optional two-argument `:default_resources_for` callback chooses the
      resources to bind when an authorization request names none. It receives
      the client and the effective scope, after the `:authorize_scope` default
      for an omitted scope (RFC 6749 §3.3), and returns a list of resource
      identifiers. It runs only when the request carries no `resource`, at the
      authorization endpoint (direct, pushed, or resumed requests), device
      authorization, and CIBA. Its result is checked exactly like a requested
      `resource`: a malformed or unserved identifier is `invalid_target`, so
      the callback cannot widen what a client may target. `[]` keeps the
      `:audience` default. Use it for clients that never send `resource`,
      such as MCP clients that skip RFC 8707, when each protected resource
      requires its own audience.

      A three-argument `:authorize_scope` policy first decides without
      resources, as before; when a default is bound it is asked again with it
      and may only narrow, so the authorization and token endpoints agree. The
      default is chosen before the principal's `:authorize_subject_scope`
      narrowing, which sees the bound resources. With the callback configured,
      device authorization and CIBA run `:authorize_scope` at the request
      endpoint to find the effective scope of a request naming no resource.
      The callback runs on each resolution of a request (including a resumed
      interaction), so it should be deterministic. A client ID metadata
      document client is passed as its self-asserted metadata; decide from its
      `client_id` URL. Grants that take `resource` on the token request
      (client credentials, token exchange, jwt-bearer) do not use it.
    * `:native_apps` - RFC 8252 (BCP 212) native-app profile options as
      `[loopback_redirect: true, loopback_include_localhost: false,
      reject_embedded_user_agents: false]`.

      The profile as a whole is off until the host classifies a client with
      `:client_native?`, which defaults to `false`. That callback — not
      anything here — is what keeps an unconfigured deployment byte-identical.

      `:loopback_redirect` is an **opt-out**, defaulting to `true`. RFC 8252
      §7.3 states the port allowance as a MUST, so it follows from a client
      being marked native: a `redirect_uri` of `http://127.0.0.1/...` or
      `http://[::1]/...` matches the registered URI on any port, while scheme,
      host, path, and query still compare exactly. Nothing else is relaxed —
      `https`, private-use schemes, remote hosts, and the hostname `localhost`
      (§8.3 discourages it) all stay exact-match, as does every non-native
      client. Set it `false` to forbid the exception server-wide: an operator
      kill switch, or a deployment certifying against a profile that mandates
      exact redirect-URI matching (the OpenID Connect and FAPI profiles do).
      Such a deployment normally has no native clients to begin with, so the
      usual answer is simply not to mark any.

      `:loopback_include_localhost` is an **opt-in**, defaulting to `false`. It
      widens the §7.3 port allowance to the bare hostname `localhost`, selecting
      `Attesto.RedirectURI`'s `:exact_allow_loopback_port_including_localhost`
      mode wherever `:exact_allow_loopback_port` would have been selected. §8.3
      recommends the IP literal over the name, but its reasons are all about
      what the *client* binds and how the user's device resolves names - a
      server refusing the request changes none of them - and real native
      clients (Claude Code's published metadata document among them) register a
      portless `http://localhost/callback` and bind an ephemeral port, which no
      strict deployment can serve at all. The name stays a distinct host
      identity: `localhost` never cross-matches `127.0.0.1` or `[::1]`, and
      everything else about the exception keeps its exact-match discipline (see
      `Attesto.RedirectURI` for the full constraint list). It is subordinate to
      `:loopback_redirect`: when that kill switch is `false`, this option has
      no effect.

      `:reject_embedded_user_agents` enables the RFC 8252 §8.12 recommendation
      that the authorization endpoint refuse requests made from an in-app
      webview, which the host application can use to observe the user's
      credentials. Detection is a `User-Agent` heuristic
      (`AttestoPhoenix.RequestContext.embedded_user_agent?/1`) and therefore
      produces false positives, which is why it is opt-in and applies to every
      client rather than only native ones — the embedding app is not
      necessarily the OAuth client.

      The remaining RFC 8252 obligations (§8.1 PKCE, §8.4 client
      authentication) likewise follow from `:client_native?` alone: they are
      strictly additional restrictions on a client the host has deliberately
      classified as native.
    * `:principal_kinds` - non-empty list of `Attesto.PrincipalKind` values
      or a zero-arity callback returning that list, passed into the core token
      configuration.
    * `:build_principal` - `(client, subject, scope -> map)`. Builds the
      principal map passed to `Attesto.Token.mint/3`. The returned `:sub` MUST
      be namespaced with the matching `Attesto.PrincipalKind` `sub_prefix`:
      `Attesto.Token` rejects an unprefixed subject at mint time
      (`:invalid_sub`). This matters most for the `client_credentials` grant
      (RFC 6749 §4.4), where the principal subject is the OAuth `client_id` -
      and Dynamic Client Registration (RFC 7591 §3.2.1) issues that id
      *unprefixed* (the host's `:register_client` chooses it; the library
      imposes no namespace). `:build_principal` is the sole seam that applies
      the prefix; the prefix is mint-time defense-in-depth (an issued token's
      `sub` is unambiguous across principal kinds), not a substitute for it.
      The protocol layer injects the authenticated OAuth `client_id` claim
      required by RFC 9068; the callback may omit it or return the same value,
      but a conflicting value fails issuance.
    * `:build_refresh_principal` - optional
      `(client, refresh_context -> map | {:error, :invalid_grant})` live policy
      check for refresh grants. It receives the authenticated client plus the
      persisted issuer and subject, effective scope and resource, refresh
      family/generation, original `acr`/`auth_time`, and authorization-session
      `session_id`. Its returned principal is used without a second
      `:build_principal` lookup; protocol-owned claims and the authenticated
      `client_id` are reconciled before minting. A deliberate denial revokes the
      refresh family before returning a generic `invalid_grant`; use it to
      enforce subject lock/deactivation, session termination, and tenant
      membership at refresh time.
    * `:authorization_grant_id_claim` - optional access-token claim name for a
      stable, opaque authorization-code family identifier. When configured,
      authorization-code and descendant refresh access tokens carry the
      authoritative `family_id`, and a token-exchange access token copies it
      from its subject token; all other grant types omit the claim. A code
      that carried no usable `family_id` is permanently ineligible: redemption
      may still create an internal refresh family, but neither its initial nor
      any refreshed access token carries the claim. Within access tokens the
      library owns the value and strips a host-supplied one before signing;
      ID Token and UserInfo callback output is host-owned and unfiltered.
      Disabled by default.
    * `:build_userinfo_claims` - `(subject, granted_scopes, requested_claims ->
      claims_map)`. Produces the claim values the UserInfo endpoint
      (OpenID Connect Core §5.3) returns for the authenticated subject. The
      host owns the claim source (its user store); the library owns only the
      scope-to-claim shaping (OpenID Connect Core §5.4) and the guarantee that
      `sub` is present (OpenID Connect Core §5.3.2). `granted_scopes` is the
      list of scopes on the access token; `requested_claims` is the per-claim
      request map from the OpenID Connect `claims` parameter (`%{}` when none).
      It may return `{:error, :invalid_token}` to refuse the subject, for
      example one disabled after the access token was minted; the endpoint
      then answers `401` with the RFC 6750 §3.1 `invalid_token` challenge.
      Claims selected for release retain the returned values, including
      `nil` (JSON `null`) and `""`. Leave claims that should be omitted out of
      the map, as recommended by [OpenID Connect Core 1.0 §5.3.2](https://openid.net/specs/openid-connect-core-1_0-errata2.html#UserInfoResponse).
      Required only when the UserInfo endpoint is mounted.
    * `:build_credential` - `(subject, credential_configuration_id,
      holder_jwk -> {:ok, credential} | {:error, reason})`. Produces the
      format-specific claim material and optional validity window for the
      OID4VCI Credential endpoint. For SD-JWT VC and JWT VC, the library binds
      `holder_jwk` as `cnf`; for mdoc, it binds the key as the MSO device key.
      An optional integer `:issued_at` sets SD-JWT VC's `iat` or mdoc MSO's
      `validityInfo.signed`; omission uses the issuance clock.
      For mdoc, the host must supply an integer `:valid_until` later than
      `:valid_from` (which defaults to the issuance clock), with `:issued_at`
      no later than `:valid_from`. The library does not choose a validity period.
      The library signs the resulting credential. Required when credential
      issuance is mounted.
    * `:build_deferred_credential` - `(subject, transaction_id -> {:ok,
      deferred_credential} | {:error, :issuance_pending} | {:error, reason})`.
      Completes a previously deferred credential (OID4VCI §9) for the
      Deferred Credential endpoint. `deferred_credential` must be
      `%{credential_configuration_id: id, holder_jwk: public_jwk,
      credential: credential_result}`. Persist `holder_jwk` and `id` when the
      original Credential request proves possession; the deferred endpoint has
      no fresh proof from which it could recover either value. The library
      validates the public key and issues the configured SD-JWT VC, JWT VC, or
      mdoc through the same holder-binding and signing path as immediate
      issuance.
      `{:error, :issuance_pending}` reports the OID4VCI `issuance_pending`
      error so the wallet retries later; any other error maps to
      `invalid_credential_request`. Required only when the Deferred
      Credential endpoint is used.

      **Security — this callback owns the ownership check.** The library
      authenticates the caller's access token and passes you its verified
      `subject`, but it does not (and cannot) know which subject a
      `transaction_id` belongs to — deferred-issuance state lives in your
      store. You MUST resolve the transaction scoped to `subject` and return an
      error (not the credential) when the `transaction_id` was not issued to
      that subject. Resolving by `transaction_id` alone is an IDOR: any
      authenticated wallet could poll another wallet's `transaction_id` and
      receive that holder's credential. Additionally, mint the `transaction_id`
      with a CSPRNG (e.g. `Attesto.Secret.generate/0`, 256-bit) so it cannot be
      guessed or enumerated.
    * `:credential_configurations_supported` - map of OID4VCI credential
      configuration identifiers to the configuration metadata advertised by
      the Credential Issuer Metadata endpoint. Required when credential
      issuance is mounted.
    * `:federation_authority_hints` - non-empty list of superior OpenID
      Federation entity identifiers to include in this entity's signed Entity
      Configuration. Optional; the claim is omitted when unset.
    * `:federation_entity_metadata` - map of OpenID Federation entity-type
      identifiers to their metadata. Optional; the claim is omitted from the
      signed Entity Configuration when unset.
    * `:status_list_store` - module implementing `Attesto.StatusListStore`,
      the allocated-index storage for IETF Token Status List (RFC-to-be)
      credential-status lists. Required when the host mounts the
      `status_list: true` route; the endpoint answers 404 for a list it
      cannot resolve through this store.
    * `:build_id_token_claims` - `(client, subject, granted_scopes,
      requested_claims -> claims_map)`. Produces the host claims merged into an
      ID Token (OpenID Connect Core §3.1.3.6 / §5.5 `id_token` member). Distinct
      from `:build_userinfo_claims`: it receives the resolved `client`, draws
      from the `claims` parameter's `id_token` member, and MUST NOT carry `sub`
      (the library sets the verified subject; a host-supplied `sub` is rejected
      by `Attesto.IDToken`). Optional - when unset the ID Token carries only the
      protocol claims.
    * `:client_id` - `(client -> String.t())`. Extracts the OAuth client
      identifier from the host's client struct.
    * `:client_jwks` - `(client -> jwks)`. Returns the client's trusted public
      JWK Set for `private_key_jwt` client authentication. Required only for
      clients that authenticate with `private_key_jwt`. If this callback
      dereferences a dynamically registered `jwks_uri`, treat it as untrusted:
      reject redirects, screen DNS and the connected IP, pin the approved
      address, and enforce response size, time, and media-type limits. Ordinary
      DCR does not automatically use the SSRF guarded CIMD fetcher.
    * `:client_redirect_uris` - `(client -> [String.t()])`. Returns the
      client's registered redirect URIs (RFC 6749 §3.1.2.2). The authorization
      endpoint exact-matches the request `redirect_uri` against this set
      (RFC 6749 §3.1.2.3); a client exposing none rejects every authorization
      request (fail closed).
    * `:authenticate_resource_owner` - `(conn, request, auth_opts ->
      {:authenticated, subject} | {:halt, conn} | {:none} | {:error,
      :login_required | :consent_required | :interaction_required |
      :server_error | :temporarily_unavailable})`.
      Establishes the resource owner for an authorization request (RFC 6749
      §3.1, OIDC Core §3.1.2.3). Returns `{:authenticated, subject}` once a
      resource owner is known (a map carrying at least `:subject`, the OIDC
      `sub`, and optionally `:auth_time`, `:acr`, `:amr`), `{:halt, conn}` to
      take over the connection (e.g. redirect to a host login page that
      re-enters the authorization endpoint), `{:none}` when no subject can be
      established without UI, an `{:error, _}` classifying why interaction is
      required (OIDC Core §3.1.2.6), or `{:error, :server_error}` /
      `{:error, :temporarily_unavailable}` when the host failed, such as a
      failed `AttestoPhoenix.Interaction.park/2` (RFC 6749 §4.1.2.1). `auth_opts` is a map carrying the OIDC Core
      §3.1.2.1 `prompt`/`max_age` directives the host must honour: `:prompt`,
      `:force_reauth` (`prompt=login`), `:interactive` (`false` for
      `prompt=none`, forbidding UI), `:max_age`, `:resumed`, `:parked_at`, and
      `:prompt_login_since` (Unix seconds on resume, otherwise nil). For
      `prompt=login`, return an `auth_time` at or after `prompt_login_since`
      on resume: the first park time for a login detour, or the bound already
      checked before a first park in consent. For a fresh request it
      must be no earlier than arrival minus 60 seconds. An unusable time is
      logged and returned as `server_error` (OIDC Core §3.1.2.3).
      The host owns all login
      UI; the library only invokes this hook. Required only when the
      authorization endpoint is mounted.
    * `:consent` - `(conn, request, subject -> {:consented, subject} |
      {:halt, conn} | {:denied, reason} | {:error, :server_error |
      :temporarily_unavailable})`. Obtains the resource owner's consent
      for an authorization request (RFC 6749 §4.1.1). Returns
      `{:consented, subject}` to proceed (the returned subject may carry
      consent-derived claims), `{:halt, conn}` to take over the connection (e.g.
      render a consent screen that re-enters the authorization endpoint), or
      `{:denied, reason}` to refuse (reported to the client as `access_denied`,
      RFC 6749 §4.1.2.1), or `{:error, :server_error}` /
      `{:error, :temporarily_unavailable}` when the host failed (reported with
      that code). When unset, consent is implicitly granted only for a
      client the host explicitly classifies as confidential. Public clients
      require an explicit consent callback before a code can be issued.
      Required when `:registration_enabled` is true and `authorization_code`
      is supported: a self-registered client can choose to be confidential.
    * `:notify_ciba_user` - `(auth_req_id, request, subject -> :ok | {:error,
      reason})`. Starts the out-of-band user-authentication step for a CIBA
      request. It runs asynchronously after the request is persisted, so the
      §7.3 acknowledgement never waits for the notification. Only `:ok` is a
      successful dispatch; an `{:error, reason}`, exception, or any other
      return is logged as a failure and the authentication request remains
      pending.
    * `:client_public?` - `(client -> boolean())`. Returns whether a client
      may authenticate without a secret and rely on PKCE.
    * `:client_native?` - `(client -> boolean())`. Returns whether a client is
      an installed native application (RFC 8252 / BCP 212). Defaults to `false`
      when unset, so a host that does not classify its clients gets no RFC 8252
      behavior. A native client always requires PKCE (§8.1) and, when it is
      also public, may not authenticate at the token endpoint with a secret
      (§8.4). See also `:native_apps`.
    * `:client_requires_mtls?` - `(client -> boolean())`. Returns whether a
      client requires mTLS-bound token issuance.
    * `:client_requires_dpop?` - `(client -> boolean())`. Returns whether a
      client requires DPoP-bound token issuance.
    * `:client_grant_types` - `(client -> [String.t()] | nil)`. Returns the
      grant types registered for this client (RFC 7591 §2). The token endpoint
      rejects a requested grant type not in the returned list. When the
      callback is unset or returns `nil`, `client_credentials`, token exchange
      (RFC 8693) and JWT bearer (RFC 7523) are refused for the client, because
      no resource owner approves those requests; every other supported grant is
      allowed.
    * `:issue_refresh_token?` - `(client, granted_scope -> boolean())`.
      Returns whether the authorization-code grant should issue an initial
      refresh token (RFC 6749 §6). When unset, the token controller issues one
      iff the granted scope contains `offline_access` (OIDC Core §11) and a
      `:refresh_store` is configured.
    * `:authorization_code_private_context` - `(context -> map | nil)`.
      Optional trusted issuance callback for host-private authorization state.
      `context` contains the authorized `:client_id`, the `:subject` id string,
      the freshly generated authorization-grant provenance `:family_id`,
      `:authentication` (the subject map the host's authentication and consent
      callbacks returned, with whatever it carries: `:subject`, `:auth_time`,
      `:sid`, `:acr`, `:amr` and any host keys), and the validated request's `:scope`
      (a list) and `:resource` (a list of RFC 8707 resource indicators, empty
      when none was requested). It contains no raw request parameters or token
      secrets. The family identifier is the value
      exposed by `:authorization_grant_id_claim` when configured, not the
      separately generated refresh-rotation family identifier. A returned map
      must be a portable JSON object
      (`Attesto.Claims.portable_json_object?/1`: string keys at every level and
      JSON-safe values) and is limited to 4 KiB once encoded. It rides with the
      authorization code inside the canonical grant `:claims` under a reserved
      namespaced key, and is supplied only as `:private_context` in the
      completion callback context. It is stripped from the redeemed core grant
      before principal construction, so it never reaches an access token, ID
      Token, refresh token, or token-exchange input. The map is persisted as
      plaintext JSONB in the authorization row; this feature is not encryption.
      Store only non-secret identifiers and policy versions such as subject IDs
      or security epochs, never credentials or token/key material. `nil` stores
      nothing.
      The reserved key belongs to the bundled authorization endpoint. A custom
      authorization-code issuer or custom reconstruction path accepting
      request-derived claims MUST reject
      `AttestoPhoenix.AuthorizationCodePrivateContext.claims_key/0` in those
      claims; `reserved?/1` is provided for that check. Exceptions from this
      callback propagate. When the authorization request came through PAR, its
      `request_uri` may already have been claimed before this callback runs, as
      with other host callbacks.
      Configure this only together with `:authorization_code_completion`;
      missing state remains valid so the host can apply flow-specific
      fail-closed policy at completion. The reverse skew fails closed on the
      library's side: a code that DOES carry private context is refused with
      generic `invalid_request` unable-to-issue-token response when no
      `:authorization_code_completion` callback is configured, so a node whose
      callback configuration or behaviour module is
      unavailable cannot issue tokens with the host's completion policy
      silently skipped. Deploy callback-capable nodes before enabling private
      context; this check cannot detect an older package version on another
      node.
    * `:authorization_code_issuance` - `(context, continuation -> result)`.
      Optional synchronous wrapper around authorization-code issuance at the
      authorization endpoint, after authentication, consent and the
      private-context callback, and before the code exists. `context` is
      `%{client_id, subject, family_id, private_context}`: the authorized
      client, the subject id string, the authorization-grant provenance id,
      and the map `:authorization_code_private_context` returned (or `nil`).
      The zero-arity continuation stores the code and returns `{:ok, code}` or
      `{:error, reason}`. A host runs it inside its own transaction and locks
      to issue the code atomically with a session or eligibility check, and
      returns the continuation's result unchanged; the one `{:ok, _}` wrapper
      of `Repo.transaction/1` is accepted. When unset, the code is issued
      directly, as before.

      The host may refuse with `{:error, %AttestoPhoenix.OAuthError{}}`. Its
      error code becomes the redirectable authorization error:
      `access_denied` when the user is no longer eligible, `server_error` or
      `temporarily_unavailable` on a host failure. `login_required` is honored
      only for a `prompt=none` request; on an interactive request, and for any
      other code, the answer is `server_error` with a log line. The error
      description is not sent to the client.

      The continuation follows the rules of
      `AttestoPhoenix.AuthorizationServer.Continuation`: one invocation, in
      the callback's process, during the callback. A success returned without
      invoking it issues nothing and is answered `server_error`. When the
      request came through PAR, its `request_uri` has already been claimed, so
      a refusal here ends that pushed request. The continuation's result holds
      the authorization code; the callback must not log or store it.
    * `:refresh_completion` - `(context, continuation -> result)`. Optional
      synchronous wrapper around the refresh grant, from rotation of the
      presented refresh token through scope policy, `:build_refresh_principal`
      and the mint. `context` is `%{client_id, subject, family_id, scope,
      resource, auth_time, acr, sid}`, read from the stored grant without
      consuming it: the authenticated client, the grant's subject, its refresh
      family, the granted scope and resource lists, the original
      authentication time and context, and the host session identifier the
      grant was issued under (`nil` when none was recorded). It carries no
      token, token hash, or host claims. The host re-checks the subject's
      eligibility and runs the continuation inside its own transaction and
      locks, returning its `{:ok, response, events}` or error result
      unchanged, or refuses with
      `{:error, AttestoPhoenix.OAuthError.new(:invalid_grant)}`. When unset,
      the grant runs directly in the order it always has.

      Rotation is the continuation's first step. A host that refuses without
      invoking the continuation has not consumed the presented token. With
      `AttestoPhoenix.Store.EctoRefreshStore` on the repo the host's
      transaction runs on, the rotation joins that transaction, so a rollback
      (a `Repo.rollback/1`, or an exception) also leaves the presented token
      usable. A refresh store that is not transactional with the host, such as
      `Attesto.RefreshStore.ETS`, cannot be rolled back: once the continuation
      has run, the presented token is rotated whatever the host returns, and a
      host that needs to refuse must do so before invoking it.

      Reuse detection is not undone by a rollback: when the continuation
      reports a replayed token, the family revocation is applied again after
      the callback returns, outside the host's transaction. The DPoP proof
      replay claim is committed before the callback and is not part of the
      continuation. A presented token with no stored record is not passed to
      the callback; the grant fails as an unknown token. The continuation
      follows the rules of `AttestoPhoenix.AuthorizationServer.Continuation`.
      With a store implementing `c:Attesto.RefreshStore.with_family_lock/2`
      (including the bundled Ecto store), the callback and continuation run
      under the family's rotation/revocation lock and the grant is rechecked
      before the callback. This also covers a request that becomes a grace
      retry while waiting. A revocation may still commit immediately after
      minting; an already minted access token is not undone. To coordinate
      host eligibility, run minting through the continuation inside the host's
      transaction and use a consistent host/family lock order. A host that
      also needs code-row locks must acquire those before entering completion.

    * `:authorization_code_completion` - `(context, continuation -> result)`.
      Optional synchronous wrapper around authorization-code completion. It is
      invoked after the code has been redeemed and before `:build_principal` or
      token minting. `context` contains only the authenticated `:client_id`, the
      grant `:subject`, its `:family_id`, and the host's `:private_context` map
      (or `nil`); it never contains the authorization code or minted token
      secrets. The zero-arity continuation performs principal construction,
      host `:build_id_token_claims` invocation, access- and ID-token minting,
      optional logout-session recording, access-token `jti` recording,
      optional generation-0 refresh-token insertion, and successful code
      finalization. A host may run it inside its own database transaction after
      locking and revalidating the subject's authorization policy.

      This is an initial authorization-code completion hook only. Scope policy
      and resource-indicator resolution precede it. Refresh, device-code, CIBA,
      pre-authorized-code, JWT-bearer, client-credentials, token-exchange, and
      every other grant type bypass the hook. It is not a per-request
      resource-server or MCP reauthorization mechanism; enforce request-time
      policy where the access token is used.

      AttestoPhoenix binds the continuation to the callback's process and
      dynamic scope and permits exactly one invocation; a second, cross-process,
      or escaped invocation is rejected before token minting or persistence. The
      callback must return the first invocation's `{:ok, response, events}` or
      `{:error, oauth_error}` result unchanged. This is enforced, not merely
      documented: a digest and outcome of the continuation's result are recorded
      and compared without retaining token strings in process state, so a
      callback that never invokes the continuation cannot pass off a fabricated
      `{:ok, response, events}` as a token set, and a callback that substitutes a
      different success is refused. The `{:ok, _}` wrapper `Repo.transaction/1`
      places around a committed return is also accepted and unwrapped, because
      that commit already carried the mint, refresh insertion, and finalization.
      Only that one wrapper layer is accepted: a nested transaction or
      `Ecto.Multi` container must be unwrapped by the host so the callback
      returns the continuation's exact result.
      A success wrapper around a failed continuation result is unwrapped to
      preserve the wire error, but emits a static warning because earlier
      continuation writes may have committed unless the callback rolled the
      transaction back.
      If the continuation raises, throws, or exits before returning and the
      callback catches that termination, an OAuth error is accepted with a
      static warning that partial writes may have occurred; a substituted
      success is refused.
      The callback is trusted same-process host code: the private process entry
      is a correctness guard against accidental interference and contract
      mistakes, not a sandbox against a hostile callback that deliberately
      inspects or mutates its own process dictionary. Host exception and crash
      formatters may render callback arguments, including `:private_context`,
      which is another reason that map must never contain secrets.
      If the continuation returns an error inside a transaction, the callback
      must roll that transaction back rather than commit the normal error tuple.
      If the continuation succeeds and the host transaction rolls back, the
      callback MUST return an error and MUST NOT return the captured success
      result. The library cannot distinguish a rollback from a commit after
      the callback returns; returning that success would serve a response whose
      writes were rolled back.
      **Rollback covers only stores using the same Ecto Repo and enclosing
      transaction as the callback.** Stores using another Repo, an independently
      committed transaction, or an external service remain outside this
      boundary. A callback may decline to continue with
      `{:error, reason}`; an `AttestoPhoenix.OAuthError` passes through, while any
      other failure is rendered as a generic token-issuance error without
      logging the reason. If the callback returns an error, raises, throws, or
      exits after the continuation succeeds, a transaction may already have
      committed code finalization; the failed client retry can then be detected
      as code reuse and revoke that response's access token and the refresh-token
      family descended from that redemption, forcing a new authorization flow
      without affecting unrelated authorization grants. Such error returns are
      logged with this consequence. Exceptions, throws, and exits get the same
      static, secret-free log before being re-raised with their original
      stacktrace; the reason and callback context are never logged. The code has
      already been claimed before this callback runs, so refusal, malformed
      persisted private context, a missing callback for a context-bearing code,
      or any callback failure before the continuation succeeds leaves it spent
      but unfinalized. The bundled Ecto store gives that claimed row a
      five-minute finalization reservation. After a successful refresh
      exchange, the bundled sweeper retains the replay marker while the refresh
      table contains an unexpired member of the issued family. This also gives
      legacy markers with a NULL family deadline a finite cleanup boundary.
      Audit events follow the final returned
      result: a substituted error does not emit the continuation's success
      events, and `issue/2` returns the normal `:token_denied` event for that
      error. Persisted or external side effects from a committed continuation
      remain the host's responsibility to reconcile.
      The spent row remains in the `:claimed` state, with no
      refresh family.
      When unset, the continuation runs directly, preserving existing behavior.
    * `:code_store` - module implementing `Attesto.CodeStore`.
    * `:refresh_store` - module implementing `Attesto.RefreshStore`.
      `AttestoPhoenix.Store.EctoRefreshStore` with a non-zero rotation grace
      also requires `config :attesto_phoenix, :refresh_successor_secret` to be
      a stable secret of at least 32 bytes. The config builder rejects that
      combination when the secret is missing or invalid.
    * `:refresh_store_backend` - optional trusted declaration that a wrapping
      refresh store persists through `AttestoPhoenix.Store.EctoRefreshStore`.
      The direct Ecto store is recognized automatically. A declared wrapper
      must implement every `Attesto.RefreshStore` callback and delegate Ecto
      operations under the same request configuration. This declaration enables
      issuer migration and the Ecto retry-secret/cleanup checks; it never
      replaces `:refresh_store` or bypasses its policy callbacks.
    * `:client_subject_type` - `(client -> "public" | "pairwise")`. The
      client's subject identifier type (OpenID Connect Core §8). Unset, every
      client is `public` and sees the host's own subject identifier. A
      `pairwise` client sees a `sub` derived from its sector identifier, the
      host subject and `:pairwise_subject_salt`
      (`Attesto.PairwiseSubject.derive/3`), the same value in its access
      tokens, ID Tokens, UserInfo responses, introspection responses and
      back-channel logout tokens. The sector identifier is the one host the
      client's registered redirect URIs share; `sector_identifier_uri` is not
      supported, so a pairwise client whose redirect URIs span hosts is refused
      wherever a `sub` would be issued. Pairwise access tokens carry an
      AES-256-GCM sealed copy of the host subject encrypted under
      `:pairwise_subject_salt` so `AttestoPhoenix.ProtectedResource` and
      introspection recover the host subject while nothing the client holds
      reveals it. At the end-session endpoint
      the `:terminate_session` context's `:subject` comes from the
      `id_token_hint`, so for a pairwise client it is the pairwise value, which
      cannot be turned back into the host subject; identify the session by
      `:sid` there. Configuring this callback
      makes discovery advertise `subject_types_supported: ["public",
      "pairwise"]` and requires `:pairwise_subject_salt`.
    * `:pairwise_subject_salt` - the secret pairwise identifiers are derived
      with: a binary of at least 32 bytes, identical on every node and never
      changed (changing it changes every pairwise `sub`). Required when
      `:client_subject_type` is configured.
    * `:client_userinfo_signed_response_alg` - `(client -> alg | nil)`. The
      client's registered `userinfo_signed_response_alg` (OpenID Connect
      Dynamic Client Registration 1.0 §2). When it names an algorithm this
      server signs with, the UserInfo endpoint answers that client with a
      signed JWT (`application/jwt`) carrying `iss` and `aud` (OpenID Connect
      Core §5.3.2). `nil`, or an unset callback, keeps the JSON response.
    * `:interaction_browser_binding` - `(conn -> binary)`. Returns a value that
      identifies the current browser, stable from the moment a request is
      parked until it is resumed and not presentable by another browser, such
      as the session secret provided by `AttestoPhoenix.Interaction.BrowserBinding`.
      Mount that plug after fetching the session and configure this callback
      as `&AttestoPhoenix.Interaction.BrowserBinding.binding/1`. Preserve the
      value across login (`renew: true` keeps session data; `drop: true` and
      `Plug.Conn.clear_session/1` do not). Losing it causes the wrong-browser
      refusal. Required to use
      `AttestoPhoenix.Interaction.park/2`; a parked request is resumed only by
      the browser whose value matches. Only a hash of the value is stored.
    * `:interaction_ttl` - how long a parked authorization request can be
      resumed, in seconds. A positive integer no greater than 3600. Default
      `600`. Parked interactions are bounded separately from `:par_max_entries`
      on the default ETS store (`:interaction_max_entries`, default `8_192`),
      and anonymous `/authorize` visitors can hold those slots up to
      `:interaction_ttl` seconds, so public deployments should rate-limit
      `/authorize` per source. For pushed (`request_uri`) requests, the
      pushed reference remains governed by `:par_ttl` when shorter than
      `:interaction_ttl`.
    * `:interaction_max_entries` - maximum live parked interactions held by
      the default ETS store, separate from `:par_max_entries`. Default `8_192`.
    * `:device_code_max_entries` - maximum live pending device-authorization
      grants retained overall across clients before `POST /oauth/device_authorization`
      refuses new requests with `503 temporarily_unavailable`. Default `1_024`.
    * `:device_code_max_entries_per_client` - maximum live pending
      device-authorization grants retained for one client before
      `POST /oauth/device_authorization` refuses new requests for that client
      with `503 temporarily_unavailable`. Default `64`.
    * `:par_store` - module implementing `AttestoPhoenix.PARStore`. Defaults to
      the single-node `AttestoPhoenix.Store.PAR.ETS`; use
      `AttestoPhoenix.Store.EctoPARStore` for a clustered/load-balanced
      deployment so a `request_uri` resolves on every node (FAPI 2.0 requires
      PAR). The default ETS store retains at most `:par_max_entries` live PAR
      rows (default `1_024`) and `:interaction_max_entries` live parked
      interactions (default `8_192`) in separate tables, and each serialized row
      (across all stores for `Interaction.park/3` and `PAR.ETS` /
      `EctoPARStore`) must fit `:par_max_record_bytes` (default 256 KiB). It
      prunes expired rows before rejecting admission with
      `temporarily_unavailable`; it never evicts a live entry.
    * `:consent_grant_store` - module implementing
      `AttestoPhoenix.ConsentGrantStore`, the single-use request-bound consent
      primitive (RFC 6749 §4.1.1). The host consent screen mints a grant when
      the resource owner authorizes; the host's `:consent` callback consumes it
      before a code is issued, so one consent click cannot approve a different
      client/redirect/scope/challenge. The library ships the Ecto-backed
      `AttestoPhoenix.Store.EctoConsentGrantStore`; there is no default, because
      the library never renders a consent screen — a host wires this only when
      it adopts the consent primitive. Read it back with
      `consent_grant_store/1`.
    * `:grant_types_supported` - the grant types the server supports. Advertised
      as `grant_types_supported` (RFC 8414 §2), enforced by the token endpoint (a
      `grant_type` outside the set is rejected), and the accepted set for dynamic
      registration. When unset, defaults to every implemented grant, including
      enabled optional grants; when set, the list is exact, including `[]`.
      Include the exact CIBA, device, JWT-bearer, or pre-authorized-code URN when
      enabling one of those features with an explicit catalog. See
      `grant_types_supported/1`.
    * `:token_endpoint_auth_methods_supported` - client authentication methods
      advertised/accepted by dynamic client registration and by the token/PAR
      endpoints when configured. When unset, the default is the exact four
      methods `client_secret_basic`, `client_secret_post`, `private_key_jwt`, and
      `none`. Add `tls_client_auth` and/or `self_signed_tls_client_auth`
      explicitly, together with the required mTLS callbacks, when those methods
      are retained. Any non-`nil` list, including `[]`, is exact, except that
      `attest_jwt_client_auth` is omitted when trusted Wallet Provider keys are
      absent and the unsupported `attest_jwt_client_auth_dpop` combined mode
      is always omitted.
    * `:trusted_wallet_provider_jwks` - trusted Wallet Provider public keys for
      `attest_jwt_client_auth`, as an RFC 7517 JWK Set, a single public JWK map,
      or a list of public JWK maps. The method is disabled and omitted from
      discovery metadata when this is unset.
    * `:wallet_attestation_challenge_store` - optional module exporting
      `issue/1` and `valid?/1`, or the config-aware `issue/2` and `valid?/2`
      callbacks used by `AttestoPhoenix.Store.NonceStore`. When configured,
      every Client Attestation PoP must carry a live server-issued Challenge.
      Missing or rejected Challenges return HTTP 400
      `use_attestation_challenge` with a fresh
      `OAuth-Client-Attestation-Challenge` header (attestation draft 11 §6).
      Use a dedicated store namespace, separate from DPoP nonces. Defaults to
      `nil`, which disables Challenge policy while retaining PoP replay checks.
      The optional `attest_jwt_client_auth_dpop` combined mode is unsupported
      and is always omitted from discovery; independent DPoP may accompany
      `attest_jwt_client_auth`.
      A validly signed, expired Client Attestation returns
      `use_fresh_attestation`; malformed credentials retain `invalid_client`.
    * `:key_attestation_trusted_jwks` - trusted keys for verifying a
      `key_attestation` header carried in a credential proof (OID4VCI key
      attestation), same shapes as `:trusted_wallet_provider_jwks`. When unset,
      a present `key_attestation` header is not inspected.
    * `:require_key_attestation` - when `true`, the credential endpoint rejects a
      proof that carries no `key_attestation` header (HAIP). Only meaningful with
      `:key_attestation_trusted_jwks`; defaults to `false`.

  ### Optional values (with defaults)

    * `:audience` - default access-token audience. This must be one absolute
      HTTPS resource identifier. Use RFC 8707 `resource` parameters and
      `:resource_indicators` when a grant may target other resources.
    * `:resource_origin` - the external origin clients address this
      configuration's protected resources by, such as
      `"https://api.example.com"`: an `https` URL with a host, an optional
      port, and no path, userinfo, query, or fragment. Default `nil`. When
      set, the DPoP `htu` a proof must sign (RFC 9449 §4.3) at every protected
      resource authenticated with this configuration is this origin followed
      by `conn.request_path`; the request's scheme, `Host` header, forwarded
      headers, and port are not used. That covers
      `AttestoPhoenix.Plug.Authenticate`, the bundled UserInfo and credential
      endpoints, and `AttestoPhoenix.DPoP.Adapter.protected_resource_opts/1`.
      When unset, the protected-resource `htu` is built from the request:
      the `Host` header, or the forwarded host from a peer in
      `:trusted_proxies`. A server that answers more than one `Host` then
      accepts a DPoP-bound token with a proof made for another server, so set
      this on every deployment that accepts DPoP-bound tokens at its
      protected resources. It is independent of `:issuer`, which names the
      authorization server and may be a different origin. Set `:htu` instead
      when this configuration's protected resources are served on several
      origins (including a bundled UserInfo endpoint on the issuer origin and
      host resources on another); the two options are mutually exclusive.
    * `:client_auth_signing_algs` - the JOSE algorithms accepted for
      `private_key_jwt` client-assertion signatures, and the set advertised as
      `token_endpoint_auth_signing_alg_values_supported` in discovery. Defaults
      to `Attesto.SigningAlg.fapi_algs/0` (PS256, ES256, legacy EdDSA over
      Ed25519, and explicit Ed25519). A non-FAPI deployment can widen it;
      verification and the advertised metadata stay in lockstep because both
      read this one value.
    * `:client_assertion_audiences` - accepted `private_key_jwt` audiences
      at the token and backchannel authentication endpoints, as a list or a
      one-arity function of the config. Defaults to the issuer identifier
      alone (RFC 10070 §4, FAPI 2.0 §5.3.2.1), the value
      every other endpoint already requires. Endpoint URLs are not accepted
      by default because they are what the 2025 audience-injection
      disclosure (CVE-2025-27370, CVE-2025-27371) relies on: a malicious AS
      republishes this server's token endpoint as its own, so a client that
      uses one key at both sends it an assertion this server would accept. A
      deployment whose clients still send an endpoint URL (older RFC 7523
      clients, FAPI-CIBA test plans) can list it explicitly as a temporary,
      nonconforming compatibility mode, for example
      `fn config -> [config.issuer, AttestoPhoenix.Config.token_endpoint_url(config)] end`;
      only this server's issuer and its own token, PAR, and backchannel
      authentication endpoint URLs are accepted, and accepted non-issuer
      audiences emit
      `[:attesto_phoenix, :client_authentication, :legacy_assertion_audience]`.
      RFC 10070 requires the issuer identifier as the sole audience for JWT
      client authentication, so measure that event and remove every extra
      audience after the remaining clients migrate. The option stays because
      CIBA Core §7.1 requires an OP to accept its token and backchannel
      authentication endpoint URLs, which FAPI-CIBA certification exercises.
      Assertions must carry a single scalar `aud` string; JSON arrays (including
      single-member arrays) are rejected.
    * `:client_auth_enforce_fapi_alg_policy` - enforce FAPI's algorithm and
      Edwards-curve restrictions for `private_key_jwt`. RSA keys require at least
      2048 bits under every policy. When unset,
      this defaults to `true` if `:client_auth_signing_algs` is omitted and to
      `false` if the host supplies an explicit algorithm list. Set it to `true`
      when narrowing the FAPI allowlist; an enforced list must remain a subset
      of `Attesto.SigningAlg.fapi_algs/0`. Set it to `false` only for an
      explicit non-FAPI policy.
    * `:request_object_policy` - an `Attesto.RequestObject.Policy` controlling
      verification of signed authorization request objects (JAR, RFC 9101).
      Defaults to `%Attesto.RequestObject.Policy{}` (generic OpenID Connect §6.1:
      `nbf`/`exp`/`typ` not required). For FAPI 2.0 Message Signing §5.3.1 set
      `Attesto.RequestObject.Policy.fapi_message_signing()`; the policy is then
      enforced both at the PAR endpoint and at `/authorize`. Supplying an
      explicit `accepted_algs` list selects non-FAPI key compatibility unless
      the policy's `enforce_fapi_alg_policy` field is `true`; the named FAPI
      policy sets that field explicitly, so narrowing its list retains FAPI's
      algorithm and Edwards-curve restrictions. RSA keys require at least 2048
      bits under every policy.
    * `:openid_provider` - whether this authorization server provides OpenID
      Connect authentication. Defaults to `true` for compatibility. OAuth-only
      hosts set it to `false`. When enabled, the reserved
      `openid` scope is added once to the effective authorization-server scope
      catalog. Provider Metadata, dynamic registration, registration defaults,
      and the built-in scope policy all consume that same catalog. This flag is
      independent of signing-key availability and of whether the optional
      bundled UserInfo route is mounted.
    * `:scopes_supported` - list of supported authorization-server scope strings
      (concrete and wildcard) advertised in discovery and used as the default
      scope catalog. With `openid_provider: true`, `openid` may be omitted from
      this input because config normalization adds it centrally. This catalog is
      not reused for protected-resource or MCP tool scope catalogs.
    * `:protected_resource_scopes_supported` - independent scope catalog for
      the bundled RFC 9728 protected-resource metadata document. When `nil`
      (the compatibility default), the raw `:scopes_supported` input is used;
      the centrally added `openid` scope is never copied. Set an explicit list
      to keep authorization-server and protected-resource policy fully separate.
      One config supplies one protected-resource document: the root URI and an
      optional `:protected_resource_paths` URI are two locations for that same
      resource and therefore share this catalog. Multi-resource hosts need a
      distinct per-resource metadata owner and scope catalog for each resource;
      `attesto_mcp` provides that routing model.
    * `:bearer_methods_supported` - the RFC 6750 access-token presentation
      methods the resource server accepts, advertised as
      `bearer_methods_supported` in the RFC 9728 protected-resource metadata
      document (`/.well-known/oauth-protected-resource`). A non-empty list of
      distinct methods, each `"header"` (§2.1) or `"body"` (§2.2) - the methods
      `AttestoPhoenix.Plug.Authenticate` accepts. The §2.3 `"query"` method is
      rejected: the plug never accepts a query-presented token, so advertising it
      would name a method the library cannot honour (and RFC 6750 §2.3 says it
      SHOULD NOT be used). Defaults to `["header"]`; add `"body"` only for a
      resource server that intentionally accepts RFC 6750 §2.2 form-body
      `access_token` credentials and wants to advertise that method.
    * `:authorization_endpoint` - absolute HTTPS authorization endpoint URL to
      advertise in OpenID Provider Metadata (RFC 6749 §3.1 / OpenID Connect
      Discovery §3). `attesto_routes/1` mounts the generic controller; the host
      supplies resource-owner authentication and consent through callbacks. It
      defaults to the URL derived from `:issuer` and `:authorize_path`.
    * `:userinfo_endpoint` - absolute HTTPS UserInfo URL to advertise in OpenID
      Provider Metadata (OpenID Connect Core §5.3), `:derived`, or `nil`.
      `attesto_routes/1` mounts the generic controller by default and the host
      supplies claim values through `:build_userinfo_claims`. A URL is an
      authoritative host declaration and remains advertised even when the host
      replaces the bundled route at the same path. `:derived` resolves through
      `userinfo_endpoint_url/1`; when the macro's local UserInfo route is
      disabled, only that derived value is eligible for suppression at the
      removed route-equivalent path. `nil` omits the member.
    * `:userinfo_scope_claims` - a map from scope to extra claim names the
      UserInfo endpoint releases for that scope, added to the OpenID Connect
      Core §5.4 set (`AttestoPhoenix.AuthorizationServer.Userinfo.standard_scope_claims/0`).
      A standard scope gains the listed names; a host-defined scope gets the
      listed names as its whole set. Default `%{}`. A name is released only
      when `:build_userinfo_claims` returns a value for it.
    * `:userinfo_always_claims` - claim names the UserInfo endpoint releases
      for every token carrying `openid`, whatever its other scopes. Default
      `[]`. Neither option may name `sub`. When `:claims_supported` is
      non-empty, every name in both options must appear in it; with the
      default empty `:claims_supported` that check is skipped.
    * `:claims_supported` - list of claim names the host's UserInfo endpoint
      and ID Tokens can return (OpenID Connect Discovery §3). Advertised in the
      OpenID Provider Metadata; omitted when unset.
    * `:claims_parameter_supported` - whether the provider accepts the OpenID
      Connect `claims` request parameter (OpenID Connect Discovery §3 /
      OpenID Connect Core §5.5). Default `false`: the authorization endpoint
      does not record a `claims` parameter on the code, the
      `:build_id_token_claims` and `:build_userinfo_claims` callbacks receive no
      requested claims from it, and UserInfo releases only the claims the
      granted scopes authorize. When `true`, the authorization endpoint records
      the parameter and UserInfo also releases each claim named in its
      `userinfo` member that `:build_userinfo_claims` returns, whatever the
      granted scopes. The host's consent step and callback then decide which
      individually requested claims may be released. Advertised in the OpenID
      Provider Metadata only when set to `true` (the core builder treats
      absence as `false` per OpenID Connect Discovery §3).
    * `:acr_values_supported` - list of Authentication Context Class Reference
      values the provider can satisfy (OpenID Connect Discovery §3 /
      OpenID Connect Core §2). Advertised only when the host configures a
      non-empty list; omitted otherwise.
    * `:ui_locales_supported` - list of BCP47 (RFC 5646) language tags the
      provider's UI supports (OpenID Connect Discovery §3). Advertised only
      when the host configures a non-empty list; omitted otherwise.
    * `:require_nonce` - require the OpenID Connect `nonce` parameter on
      OpenID Connect Authentication Requests (OpenID Connect Core §3.1.2.1).
      Default `false`. When `true`, the authorization endpoint passes
      `require_nonce: true` to `Attesto.AuthorizationRequest.validate/2` for a
      request whose scope contains `openid`, so a missing `nonce` on an OIDC
      request is rejected with a redirectable `invalid_request` error. A
      non-OpenID OAuth 2.0 request is never affected (RFC 6749 keeps the
      authorization code at SHOULD, never requiring a `nonce`). The host sets
      this per its own OpenID Provider policy.
    * `:require_pushed_authorization_requests` - require front-channel
      authorization requests to use a PAR `request_uri` issued by this server
      (RFC 9126). Default `false`.
    * `:authorization_response_iss` - include the RFC 9207 `iss` authorization
      response parameter on success and error redirects. Default `true`
      (authorization-server mix-up defense, mandated by FAPI 2.0); set `false`
      only for a deployment that must omit it.
    * `:require_https` - enforce HTTPS on incoming endpoint requests. Default
      `true`. This transport gate never relaxes the standards-required HTTPS
      issuer or advertised endpoint validation.
    * `:trusted_proxies` - list of trusted proxy CIDRs/IPs controlling whether
      `X-Forwarded-*` headers are honored. Default `[]` (no forwarded trust).
    * `:response_modes_supported` - the authorization response modes this
      server accepts and advertises as `response_modes_supported`: a non-empty
      list drawn from `Attesto.AuthorizationRequest.supported_response_modes/0`,
      which is also the default. An authorization or pushed request for a mode
      outside the list is answered with a redirectable `invalid_request`. A
      request with no `response_mode` asks for `query`, so leaving `"query"`
      out makes an explicit mode mandatory. `"form_post"` (OAuth 2.0 Form Post
      Response Mode) delivers the response as an auto-submitted HTML form POST
      to the redirect URI.
    * `:access_token_ttl` - access-token lifetime, seconds. Default `900`.
    * `:id_token_ttl` - ID Token lifetime, seconds (the distance from `iat` to
      `exp`, OIDC Core §2). A positive integer no greater than
      `Attesto.IDToken.max_lifetime_seconds/0` (`3600`). Default `3600`. It applies to
      every ID Token this server mints, including those from the CIBA grant.
    * `:id_token_azp` - whether minted ID Tokens carry the `azp` claim.
      `:never` (the default) omits it. `:always` sets `azp` to the client the
      ID Token is issued to. OIDC Core §2 makes `azp` OPTIONAL and says
      implementations not using extensions "are encouraged to not use azp", so
      `:always` runs against that encouragement; it exists for relying parties
      that check `azp` on a single-audience ID Token.
    * `:refresh_token_ttl` - refresh-token inactivity lifetime, seconds. Must be a positive
      integer no greater than `2_147_483_647`. Default `1_209_600`.
    * `:refresh_token_max_lifetime` - optional positive lifetime, seconds, for
      an entire refresh family. New families persist a fixed deadline and
      every rotation is capped by it (RFC 10017 §6.3.2.3), as is the lifetime
      of each access token minted at refresh. Default `nil`;
      existing families without a deadline retain their inactivity policy.
      The bundled Ecto code store retains a successful authorization-code
      replay marker while the refresh table contains an unexpired member of the
      issued family, including when this setting is `nil`. With a
      `:refresh_store` that does not persist through
      `AttestoPhoenix.Store.EctoRefreshStore`, the marker is kept until the
      family deadline this setting fixes, and indefinitely when it is `nil`.
    * `:refresh_token_expiration_metadata` - opt into the experimental
      `draft-ietf-oauth-refresh-token-expiration-03` token-timeout response and
      discovery fields. Default `false`. This advertises credential expiry;
      it does not assert an authorization lifetime.
    * `:refresh_token_rotation_grace_seconds` - idempotency window, in
      seconds, during which a just-rotated refresh token can be retried and
      receive the same successor refresh token instead of being treated as a
      reuse attack. Must be a non-negative integer no greater than
      `:refresh_token_ttl`. Default `60`; set `0` for strict immediate reuse
      revocation. A non-zero window is important for clients that lose the
      first rotation response and retry the previous token (OAuth 2.0 Security
      BCP §4.14.2; FAPI 2.0 Security Profile §5.3.2.1). Inside the window a
      retry is accepted from any presenter that passes the family's binding
      check: client authentication for a confidential client, the bound key
      for a DPoP- or attestation-bound family, and only the public
      `client_id` for a public client whose refresh token was issued without
      a DPoP proof. Someone who copied such an unbound public-client token
      before it was rotated can redeem it inside the window, receives the
      same successor as the legitimate client, and the family is not revoked;
      reuse is detected only on a presentation after the window. Public
      clients that send DPoP proofs receive key-bound refresh tokens and are
      not exposed this way. Use `0`, or a shorter window, when public clients
      refresh without DPoP and immediate reuse detection takes priority over
      retry recovery. Rotation runs before `:authorize_scope` and the principal
      callbacks (`:build_refresh_principal` / `:build_principal`), so a policy
      refusal during refresh leaves the presented token consumed with its
      successor withheld. Under a positive grace window, a later retry within
      the window returns the stored successor; with `0` (or after the window
      closes), the client's next attempt with that token triggers refresh-token
      reuse detection and revokes the family. Hosts that refuse a refresh
      before rotation can run policy checks inside `:refresh_completion` before
      invoking its continuation, or roll back a database transaction around the
      continuation on refusal. With the bundled Ecto
      refresh store, a non-zero value requires the application-wide
      `:refresh_successor_secret` described under `:refresh_store`, a positive
      `:sweep_interval_ms`, and supervision of the packaged sweeper or an
      equivalent cleanup process.
    * `:authorization_code_ttl` - authorization-code lifetime, seconds. Default `60`.
    * `:dpop_enabled` - enable DPoP sender-constraint support. Default `true`.
    * `:dpop_bound_access_tokens_required` - require every token-endpoint
      access token to be DPoP-bound, regardless of the individual client
      callback, and advertise that requirement in authorization-server
      metadata. Default `false`. This is the explicit experimental opt-in from
      `draft-ietf-oauth-as-metadata-dpop-required-00`; the draft can change.
      Requires `:dpop_enabled`.
    * `:dpop_nonce_required` - require server-issued DPoP nonces. Default `false`.
    * `:mtls_enabled` - enable mTLS (RFC 8705) `cnf` binding. Default `false`.
    * `:mtls_endpoint_aliases` - RFC 8705 §5 endpoint-name-to-HTTPS-URL map for
      a listener that requests client certificates separately from conventional
      endpoints. Omitted by default.
    * `:registration_enabled` - enable `/oauth/register`. Default `false`.
      Requires `:register_client` and, when `authorization_code` is in
      `:grant_types_supported`, `:consent`.
    * `:registration_default_application_type` - `"web"` (default) or
      `"native"`, used only when registration omits `application_type`.
      An explicit client value is never overridden. The native host profile
      applies the configured native-app redirect policy; it does not permit
      arbitrary HTTP redirects.
    * `:registration_default_scope` - the scope assigned to a dynamically
      registered client (RFC 7591 §2) when its request omits `scope`, echoed
      back in the §3.2.1 response. `:scopes_supported` assigns the full catalog;
      a list assigns that explicit subset (validated against `:scopes_supported`
      at boot). Default `nil` - a scopeless registration stays scopeless
      (fail-closed). Setting this lets a scopeless DCR client (e.g. an MCP/agent
      client) register with a usable scope without each host reinventing it.
    * `:registration_grant_types` - the grant types a dynamic registration
      (RFC 7591 §2) may request. A list is enforced exactly and must be a
      subset of `:grant_types_supported` (validated at boot). Default `nil` -
      the supported subset of `authorization_code`, `refresh_token`, and the
      RFC 8628 device grant, the grants in which a resource owner approves
      the client. `client_credentials`, JWT-bearer, token exchange, and CIBA
      must be listed explicitly, and only behind an admission control, since
      an anonymous registration could otherwise claim a grant that mints
      tokens with no resource owner in the loop. Read it back with
      `registration_grant_types/1`.
    * `:client_id_metadata` - Client ID Metadata Document support - CIMD
      (`draft-ietf-oauth-client-id-metadata-document-03`, IETF OAuth WG). A
      keyword list configuring whether (and how) the authorization server
      dereferences an HTTPS `client_id` URL to a client metadata document. The
      whole feature is off by default; when `enabled: true`, discovery
      advertises `client_id_metadata_document_supported` and
      `AttestoPhoenix.ClientIdMetadata.Resolver` resolves a CIMD `client_id`
      through the configured fetcher and cache. Read it back with
      `client_id_metadata/1` (the merged, defaulted keyword list) or the
      `client_id_metadata_enabled?/1` predicate. Recognized members, with their
      defaults:

        * `:enabled` - master switch. Default `false`.
        * `:fetcher` - module implementing
          `AttestoPhoenix.ClientIdMetadata.Fetcher` (the SSRF-guarded outbound
          `GET`). Default `AttestoPhoenix.ClientIdMetadata.Fetcher.Req`. A host
          may override with its own HTTP stack or a CIMD proxy service.
        * `:cache` - module implementing
          `AttestoPhoenix.ClientIdMetadata.Cache`. Default
          `AttestoPhoenix.ClientIdMetadata.Cache.Ecto` (cluster-coherent); a
          single-node deployment may select
          `AttestoPhoenix.ClientIdMetadata.Cache.ETS`.
        * `:allow_loopback` - permit loopback addresses (the draft's "AS runs on
          loopback" exception; development only). Default `false`.
        * `:max_document_bytes` - body size cap for the fetched document
          (draft's recommended 5 KB). Default `5_120`.
        * `:request_timeout_ms` - connect and receive timeout for the fetch.
          Default `5_000`.
        * `:cache_ttl_bounds` - `{fallback_seconds, max_seconds}` for HTTP
          freshness (RFC 9111). Explicit freshness is reduced by the response's
          current age and capped at the maximum, never raised to the fallback.
          Responses without explicit freshness use the age-adjusted fallback.
          Default `{60, 86_400}`.
        * `:require_same_origin_redirect_uri` - additionally require the request
          `redirect_uri` to be same-origin with the `client_id` URL, on top of
          the exact-match against the document's `redirect_uris` (draft §2 MAY,
          enforced by default here). Default `true`.
        * `:allowed_hosts` - optional allowlist of hostnames a CIMD `client_id`
          URL may resolve through; `nil` means "any public host" (subject to the
          fetcher's SSRF guard). Default `nil`.
        * `:blocked_hosts` - hostnames a CIMD `client_id` URL must never resolve
          through, checked before any network work. Default `[]`.
          Host policies use lowercase IDNA ASCII names with one terminal root
          dot removed, for both metadata documents and remote JWKS.
        * `:max_concurrent_fetches` / `:max_concurrent_fetches_per_host` -
          node-wide outbound concurrency limits. Defaults `16` / `4`.
        * `:max_fetches_per_window` / `:max_fetches_per_host_per_window` -
          node-wide outbound request limits. Defaults `120` / `30` within
          `:fetch_rate_window_ms` (default `60_000`). Documents and remote
          JWKS share these quotas; requests over a limit fail closed.
          A fetch is charged when it is admitted, whether or not it succeeds,
          and the `client_id` URL comes from an unauthenticated request. A
          caller who presents fresh uncached URLs can therefore spend the
          node-wide quota (on any hosts) or one host's quota (on that host)
          and leave every uncached CIMD client that depends on it unresolved,
          answered `invalid_client`, until the window resets. Cached clients
          keep working. Set `:allowed_hosts` when the client hosts are known,
          size the quotas and the `:cache_ttl_bounds` fallback for the
          expected clients, and rate-limit the authorization endpoint per
          source in front of the application.
        * `:failure_backoff_ms` - short failure suppression. Default `1_000`.
        * `:max_flow_entries` - maximum coordinator bookkeeping entries.
          Default `1_024`.
        * `:max_singleflight_waiters` - maximum followers sharing one
          concurrent resolution. Default `32`.
        * `:cache_max_entries` - maximum entries in the built-in ETS and Ecto
          caches, with expired entries pruned before the earliest-expiring
          entries are evicted. ETS is node-wide; Ecto is per repository/schema.
          Default `1_024`. Custom caches must implement their own bounds.
        * `:cache_max_record_bytes` - maximum serialized size of a built-in
          cache record, including attached JWKS. Default `16_384` bytes.
    * `:replay_check` - DPoP `jti` replay check as a two-argument function,
      `{module, function}`, or `{module, function, extra_args}` callback.
      DPoP and jwt-bearer assertions default to the node-local ETS replay cache;
      supervise `{Attesto.DPoP.ReplayCache, single_node?: true}` only for a
      deployment with one node. Multiple nodes (including a rolling deploy)
      must configure a shared callback, such as
      `AttestoPhoenix.Store.EctoReplayCheck.check_and_record/2`, on every node.
      Do not supervise the local cache when using a shared callback.
      CIBA configurations
      that require signed authentication requests must set this explicitly so
      request-JWT replay protection cannot be omitted or left unsupervised. An
      optional signed request is rejected at runtime when this callback is nil.
    * `:nonce_store` - `Attesto.DPoP.NonceStore` implementation. No store is
      selected by default. A capable store is required when
      `:dpop_nonce_required` is `true`; use
      `Attesto.DPoP.NonceStore.ETS` on one node or
      `AttestoPhoenix.Store.EctoNonceStore` across nodes.
    * `:presentation_session_store` - module implementing
      `Attesto.PresentationSessionStore` for verifier-side OID4VP request state.
      Required when the host mounts the `presentation: true` routes or calls
      `AttestoPhoenix.Verifier`.
    * `:verifier_client_id` - verifier identifier placed in the presentation
      request and used as the holder Key Binding JWT audience. Required when
      creating verifier presentation requests with the default or
      `"redirect_uri"` client-id scheme.
    * `:verifier_client_id_scheme` - OID4VP verifier client-id scheme. `nil`
      (the default) and `"redirect_uri"` retain the configured
      `:verifier_client_id`; `"x509_san_dns"` derives the identifier from
      `:verifier_dns`; `"x509_hash"` derives it from the leaf certificate's
      SHA-256 hash (HAIP 1.0 §5).
    * `:verifier_x5c` - verifier certificate chain as DER binaries, leaf first.
      Required for `"x509_san_dns"` and `"x509_hash"`. Identifies
      the request signer; it does not establish trust in credential issuers.
    * `:verifier_trusted_certificates` - non-empty list of DER issuer trust
      anchors, or `nil` (default). PEM is not accepted, matching `:verifier_x5c`.
      Sessions use `{:trusted_certificates, anchors}` exclusively. Cannot be
      combined with `:verifier_issuer_trust` or per-request `:issuer_trust`.
      Core validates SD-JWT VC `x5c` and mdoc issuerAuth `x5chain` paths.
    * `:verifier_certificate_trust` - optional one-argument host callback
      receiving the validated leaf-first DER chain. Return `:ok` to allow it
      or `{:error, reason}` to refuse it. Accepts a function, `{module, function}`,
      or `{module, function, extra_args}`. Forwarded as `:certificate_trust`;
      never persisted in the session and cannot override core validation.
    * `:verifier_status_resolver` - optional 2-arity callback receiving the
      signed credential's status URI and requested media type. Returns
      `{:ok, binary}` or `{:error, reason}`. The default uses
      `Attesto.StatusList.fetch/3`: HTTPS, public addresses, pinned DNS, no
      redirects, a five-second deadline and a 1 MiB cap. Status references
      are always enforced; fetch and verification failures reject the
      presentation. A custom callback owns equivalent transport protection.

    * `:verifier_haip` - boolean, default `true`, forwarded as `:haip` for
      certificate verification. HAIP forbids self-signed leaves and chains
      containing a trust anchor. `false` retains certificate path validation.
    * `:verifier_issuer_trust` - optional default for the existing per-request
      `:issuer_trust`: `{:issuer_jwks, keys}` or `{:resolve_issuer, callback}`.
      Resolver callbacks accept the same forms as `:verifier_certificate_trust`.
      Mutually exclusive with `:verifier_trusted_certificates` at boot. When
      both settings are absent, the host must supply per-request issuer trust.
    * `:verifier_dns` - dNSName advertised by the verifier. Required when
      `:verifier_client_id_scheme` is `"x509_san_dns"`.
    * `:presentation_response_mode` - OID4VP response mode advertised to wallets.
      Defaults to `"direct_post"`; `"direct_post.jwt"` encrypts redirect responses.
      `"dc_api.jwt"` selects the Digital Credentials API with encrypted responses.
      Both encrypted modes use a fresh P-256 recipient key per session.
      The encrypted mode follows HAIP 1.0 §5.2 and the request and response
      validation rules in the [W3C Digital Credentials API Working Draft §§6.5 and 6.6](https://www.w3.org/TR/2026/WD-digital-credentials-20261204/#validate-request-data).
    * `:verifier_dc_api_origin` - the HTTPS origin of the document that calls
      `navigator.credentials.get`, such as `"https://verifier.example"`. Use the
      embedded document's origin when the calling document is in a cross-origin
      iframe (W3C Digital Credentials API Working Draft, document origin).
      Required for `"dc_api.jwt"` and optional otherwise. Validated at boot,
      with no path, trailing slash, credentials,
      query, fragment, or explicit default port. Recorded in the session's
      signed request as `expected_origins` and used for core `:dc_api_origin`.
      Use a separately validated Config for each origin; never populate it
      from request headers, parameters, or wallet data.
    * `:verifier_accepted_algs` - credential issuer algorithm list forwarded as
      `:accepted_algs`. The default `nil` retains core's ES256-only mdoc policy
      and the existing SD-JWT policy. An explicit list may include `"ES256"`,
      `"ES384"`, and `"ES512"`; an empty list denies all issuer signatures. Core enforces
      P-256/P-384/P-521 pairing. SD-JWT issuer checks also receive this option
      and retain core's separate FAPI policy. Device authentication is unchanged.
    * `:sweep_interval_ms` - interval for `AttestoPhoenix.Store.Sweeper`.
      `start_link/1` rejects an unset or non-positive value. The installer adds
      the supervised process automatically; manual Ecto configurations must
      add it after the repo when positive refresh retry grace or the bundled
      Ecto logout-session store is enabled. The sweeper also retries released
      and expired back-channel logout delivery leases.
      Configuration validates the interval but cannot prove that the host has
      actually supervised the process.
    * `:on_invalid_id_token_hint` - what the end-session endpoint does with an
      `id_token_hint` that fails verification. `:reject` (the default) answers
      `400` before `:terminate_session` runs. `:terminate_session` runs the
      callback with `%{subject: nil, sid: nil, client_id: nil, hint: :invalid}`
      so the host can ask the End-User whether to log out (RP-Initiated Logout
      1.0 §2, §4). `post_logout_redirect_uri` is never honored for such a
      request. The `:terminate_session` context always carries `:hint`:
      `:verified`, `:absent` or `:invalid`.
    * `logout: [retry_initial_delay_seconds: ..., retry_max_delay_seconds: ...]`
      - bounded exponential backoff for failed deliveries in the bundled Ecto
      logout-session store. Defaults to 30 seconds initially and 3,600 seconds
      maximum. A due retry runs on the next configured sweeper interval.
    * `:schema_prefix` - optional PostgreSQL schema selected by Ecto's
      `prefix:` option for every generated table and index. It must be `nil` or
      a non-empty, lowercase ASCII PostgreSQL schema identifier containing only
      letters, digits, and underscores, beginning with a letter or underscore
      and no longer than 63 bytes. The 2.x `:table_prefix` option is rejected;
      it did not identify one runtime layout: generated migrations could use
      literal names in `public`, while most stores queried canonical public
      tables and only the CIBA store and sweeper used it as an Ecto schema
      prefix. Inventory an existing database before selecting this value.

  ### Endpoint paths advertised in metadata

  The discovery documents (RFC 8414 §3, OpenID Connect Discovery §4) and the
  RFC 7591 §3.2.1 registration response advertise absolute endpoint URLs built
  from the `:issuer` and the request path each endpoint is mounted at. By
  default the OAuth endpoints live under `/oauth/*` (the historic surface), but
  a host that mounts them elsewhere (for example under `/mcp/oauth/*` to avoid
  colliding with a legacy provider) MUST advertise the paths it actually serves
  or clients are misdirected. These keys control that, all additive with
  defaults that reproduce the historic `/oauth/*` surface exactly:

    * `:oauth_path_prefix` - path segment prepended to every OAuth endpoint
      tail. Default `"/oauth"`, yielding the historic `/oauth/token`,
      `/oauth/par`, etc. A host mounting under `/mcp/oauth` sets
      `oauth_path_prefix: "/mcp/oauth"` to advertise `/mcp/oauth/token` and so
      on. This is the FULL client-visible mount prefix, since the controllers
      cannot see the surrounding Phoenix `scope`. It does not relocate the
      router macro's discovery or JWKS routes. Those discovery routes are the
      fixed origin-issuer forms; see `AttestoPhoenix.Router` for the
      path-bearing issuer boundary.
    * `:authorize_path`, `:token_path`, `:par_path`, `:revocation_path`,
      `:introspection_path`, `:registration_path`, `:userinfo_path` - explicit per-endpoint path
      overrides. When set, the override wins over `:oauth_path_prefix` for that
      one endpoint (the integrator's "explicit endpoint overrides plus sane
      defaults"). Each defaults to `nil`, meaning "derive from
      `:oauth_path_prefix`". An override is an absolute path reference
      (`"/custom/token"`), advertised verbatim merged onto the issuer.

  Use the resolver helpers (`token_endpoint_url/1`, `par_endpoint_url/1`,
  `revocation_endpoint_url/1`, `registration_endpoint_url/1`,
  `userinfo_endpoint_url/1`, `authorize_endpoint_url/1`, `jwks_uri/1`, and the
  resolved-path helpers `token_path/1` and friends) rather than re-deriving the
  URLs in callers. The bundled router macro mounts fixed `/oauth/*` tails and
  takes the path before that segment as its `:prefix`; hosts that use an
  explicit endpoint override must mount a matching route themselves.

  ## Recommended production callback contracts

  The loose `*_client`, `*_principal`, `authorize_scope`, consent, registration,
  and event callbacks above are grouped into named behaviours that document the
  full contract (with the governing RFC for each callback) and serve as the
  recommended production shape: `AttestoPhoenix.ClientStore`,
  `AttestoPhoenix.PrincipalStore`, `AttestoPhoenix.ScopePolicy`,
  `AttestoPhoenix.ConsentPolicy`, `AttestoPhoenix.RegistrationStore`, and
  `AttestoPhoenix.EventSink`. Wiring stays identical: pass an anonymous
  function, a `{module, function}` pair, or a `{module, function, extra_args}`
  triple per key as documented above. The behaviours are the contract; the
  Config keys are how a host installs an implementation.

  ## Behaviour-module Config keys

  Rather than wiring every host callback as an individual flat key, a host may
  install one behaviour module per concern and let the library resolve each
  callback from it:

    * `:client_store` - a module implementing `AttestoPhoenix.ClientStore`.
    * `:principal_store` - a module implementing `AttestoPhoenix.PrincipalStore`.
    * `:consent_policy` - a module implementing `AttestoPhoenix.ConsentPolicy`.
    * `:scope_policy` - a module implementing `AttestoPhoenix.ScopePolicy`.
    * `:event_sink` - a module implementing `AttestoPhoenix.EventSink`.
    * `:registration` - a module implementing `AttestoPhoenix.RegistrationStore`.
    * `:claims_provider` - a module implementing `AttestoPhoenix.ClaimsProvider`.

  Each per-callback value is resolved through the matching resolver fun on this
  module (`client_id_fun/1`, `load_principal_fun/1`, `consent_fun/1`, and so on)
  with a single precedence: the explicit flat key wins when set; otherwise, when
  a behaviour module is installed and exports the corresponding behaviour
  callback (after `Code.ensure_loaded/1`), the `{module, function}` pair is used;
  otherwise the resolution is `nil` (and the consumer's existing fail-closed
  default applies). Flat keys therefore never break: a host that wires the
  individual callbacks keeps the exact behaviour it had. `new/1` validates at
  boot that any installed behaviour module is loadable and exports the callbacks
  it claims, so a typo'd or partial module fails fast rather than silently
  resolving to `nil` at request time.
  """

  alias Attesto.Keystore.StaticAKP
  alias Attesto.Mdoc.Origin
  alias Attesto.RequestObject.Policy
  alias Attesto.ResourceIndicator
  alias AttestoPhoenix.AuthorizationServer.Userinfo
  alias AttestoPhoenix.Callback
  alias AttestoPhoenix.ClientIdMetadata
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient
  alias AttestoPhoenix.ClientIdMetadata.Fetcher.Req
  alias AttestoPhoenix.ClientIdMetadata.HostPolicy
  alias AttestoPhoenix.Config.Endpoints
  alias AttestoPhoenix.Store.EctoLogoutSessionStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias AttestoPhoenix.Store.PAR.ETS
  alias AttestoPhoenix.URLComparison

  # Only the plain required *values* are enforced by `struct!/2`. The required
  # *capabilities* (`:load_client`, `:verify_client_secret`, `:load_principal`)
  # are NOT enforced here, because a host may supply them via an installed
  # behaviour module (`:client_store` / `:principal_store`) instead of a flat
  # callback. They are validated by resolution in `validate!/1` so the
  # behaviour-module install path actually works.
  @max_refresh_token_ttl_seconds 2_147_483_647
  @max_logout_retry_delay_seconds 86_400
  # PostgreSQL truncates unquoted identifiers at NAMEDATALEN - 1 bytes. Keep
  # this setting deliberately narrower than the quoted-identifier grammar so
  # it is safe to use as an Ecto schema prefix in every generated query.
  @max_schema_prefix_bytes 63
  @request_config_process_key {__MODULE__, :request_config}
  @request_protocol_config_process_key {__MODULE__, :request_protocol_config}
  @enforce_keys [
    :issuer,
    :keystore,
    :repo
  ]
  defstruct [
    :issuer,
    :keystore,
    :access_token_keystore,
    :vc_keystore,
    :repo,
    :load_client,
    :verify_client_secret,
    :verify_dummy_client_secret,
    :client_auth_method,
    :load_principal,
    :client_store,
    :principal_store,
    :consent_policy,
    :scope_policy,
    :event_sink,
    :registration,
    :claims_provider,
    :client_auth_signing_algs,
    :client_auth_enforce_fapi_alg_policy,
    :client_assertion_audiences,
    :trusted_wallet_provider_jwks,
    :wallet_attestation_challenge_store,
    :key_attestation_trusted_jwks,
    :require_key_attestation,
    :request_object_policy,
    :audience,
    :authorize_scope,
    :authorize_subject_scope,
    :on_event,
    :send_error,
    :no_store,
    :www_authenticate,
    :resource_metadata,
    :resource_metadata_resolver,
    :htu,
    :resource_origin,
    :cert_der,
    :forwarded_cert_der,
    :client_certificate_chain_validated?,
    :client_mtls_metadata,
    :register_client,
    :unregister_client,
    :client_registration_access_token_hash,
    :client_registration_metadata,
    :update_client,
    :introspection_authorize,
    :principal_kinds,
    :build_principal,
    :build_refresh_principal,
    :authorization_grant_id_claim,
    :build_userinfo_claims,
    :build_credential,
    :build_deferred_credential,
    :build_id_token_claims,
    :client_id,
    :client_jwks,
    :client_redirect_uris,
    :authenticate_resource_owner,
    :consent,
    :authenticate_device_user,
    :render_device_verification,
    :authenticate_ciba_user,
    :notify_ciba_user,
    :client_ciba_registration,
    :ciba_store,
    :backchannel_authentication_path,
    :client_public?,
    :client_native?,
    :client_requires_mtls?,
    :client_requires_dpop?,
    :client_grant_types,
    :issue_refresh_token?,
    :authorization_code_private_context,
    :authorization_code_completion,
    :authorization_code_issuance,
    :refresh_completion,
    :resolve_jwt_bearer_subject,
    :code_store,
    :refresh_store,
    :refresh_store_backend,
    :par_store,
    :consent_grant_store,
    :grant_types_supported,
    :token_endpoint_auth_methods_supported,
    :authorization_endpoint,
    :userinfo_endpoint,
    :replay_check,
    :nonce_store,
    :sweep_interval_ms,
    :schema_prefix,
    :authorize_path,
    :token_path,
    :par_path,
    :revocation_path,
    :introspection_path,
    :registration_path,
    :userinfo_path,
    :device_authorization_path,
    :device_verification_path,
    :device_code_store,
    :pre_authorized_code_store,
    :credential_offer_store,
    :c_nonce_store,
    :status_list_store,
    :presentation_session_store,
    :verifier_encryption_keystore,
    :credential_encryption_keystore,
    :verifier_client_id,
    :verifier_client_id_scheme,
    :verifier_x5c,
    :verifier_trusted_certificates,
    :verifier_certificate_trust,
    :verifier_issuer_trust,
    :verifier_dns,
    :verifier_dc_api_origin,
    :credential_configurations_supported,
    :federation_authority_hints,
    :federation_entity_metadata,
    :end_session_path,
    :logout_session_store,
    :terminate_session,
    :render_logged_out,
    :render_authorization_error,
    :render_end_session_error,
    :client_post_logout_redirect_uris,
    :client_backchannel_logout_uri,
    :client_backchannel_logout_session_required,
    :client_frontchannel_logout_uri,
    :client_frontchannel_logout_session_required,
    :check_session_path,
    :mtls_endpoint_aliases,
    oauth_path_prefix: "/oauth",
    openid_provider: true,
    scopes_supported: [],
    protected_resource_scopes_supported: nil,
    registration_default_scope: nil,
    registration_grant_types: nil,
    registration_default_application_type: "web",
    bearer_methods_supported: ["header"],
    claims_supported: [],
    acr_values_supported: [],
    ui_locales_supported: [],
    claims_parameter_supported: false,
    require_nonce: false,
    require_pkce: true,
    require_pushed_authorization_requests: false,
    authorization_response_iss: true,
    cors_origins: :*,
    require_https: true,
    trusted_proxies: [],
    response_modes_supported: Attesto.AuthorizationRequest.supported_response_modes(),
    access_token_ttl: 900,
    id_token_ttl: 3600,
    id_token_azp: :never,
    on_invalid_id_token_hint: :reject,
    userinfo_scope_claims: %{},
    userinfo_always_claims: [],
    refresh_token_ttl: 1_209_600,
    refresh_token_max_lifetime: nil,
    refresh_token_expiration_metadata: false,
    refresh_token_rotation_grace_seconds: 60,
    bind_unbound_refresh_families: :reject,
    client_auth_method_validation: :runtime,
    client_secret_auth_method_policy: :strict,
    authorization_code_ttl: 60,
    par_ttl: 90,
    interaction_ttl: 600,
    pairwise_subject_salt: nil,
    client_subject_type: nil,
    client_userinfo_signed_response_alg: nil,
    interaction_browser_binding: nil,
    par_max_entries: 1_024,
    interaction_max_entries: 8_192,
    par_max_record_bytes: 262_144,
    device_code_max_entries: 1_024,
    device_code_max_entries_per_client: 64,
    dpop_enabled: true,
    dpop_bound_access_tokens_required: false,
    post_quantum_signatures: false,
    dpop_nonce_required: false,
    mtls_enabled: false,
    registration_enabled: false,
    client_id_metadata: [],
    jwt_bearer: [],
    identity_chaining: [],
    native_apps: [],
    resource_indicators: [],
    device_authorization: [],
    ciba: [],
    ciba_ping_http_client: AttestoPhoenix.CIBAPing.Req,
    logout: [],
    session_management: [],
    presentation_response_mode: "direct_post",
    credential_encryption_required: false,
    verifier_haip: true,
    verifier_accepted_algs: nil,
    verifier_status_resolver: nil,
    basic_realm: "OAuth"
  ]

  # A host callback is an anonymous function, a `{module, function}` pair, or a
  # `{module, function, extra_args}` triple. The triple is NOT `mfa()`: its third
  # element is a list of extra arguments appended after the call arguments
  # (`apply(module, function, args ++ extra)`), not an arity. Spelling it `mfa()`
  # would type that element as `arity()` (`0..255`), which contradicts the
  # `is_list/1` dispatch in every `invoke/2` helper that consumes this type.
  @type callback :: function() | {module(), atom()} | {module(), atom(), [any()]}

  @type t :: %__MODULE__{
          issuer: String.t(),
          keystore: module(),
          access_token_keystore: module() | nil,
          vc_keystore: module() | nil,
          repo: module(),
          load_client: callback(),
          verify_client_secret: callback(),
          verify_dummy_client_secret: callback() | nil,
          client_auth_method: callback() | nil,
          load_principal: callback(),
          client_store: module() | nil,
          principal_store: module() | nil,
          consent_policy: module() | nil,
          scope_policy: module() | nil,
          event_sink: module() | nil,
          registration: module() | nil,
          claims_provider: module() | nil,
          client_auth_signing_algs: [String.t()] | nil,
          client_auth_enforce_fapi_alg_policy: boolean() | nil,
          client_assertion_audiences: [String.t()] | (t() -> [String.t()]) | nil,
          trusted_wallet_provider_jwks: map() | [map()] | nil,
          wallet_attestation_challenge_store: module() | nil,
          key_attestation_trusted_jwks: map() | [map()] | nil,
          require_key_attestation: boolean() | nil,
          request_object_policy: Policy.t() | nil,
          audience: String.t() | nil,
          authorize_scope: callback() | nil,
          authorize_subject_scope: callback() | nil,
          on_event: callback() | nil,
          send_error: callback() | nil,
          no_store: callback() | nil,
          www_authenticate: callback() | nil,
          resource_metadata: String.t() | nil,
          resource_metadata_resolver: callback() | nil,
          basic_realm: String.t(),
          htu: callback() | nil,
          resource_origin: String.t() | nil,
          cert_der: callback() | nil,
          forwarded_cert_der: callback() | nil,
          client_certificate_chain_validated?: callback() | nil,
          client_mtls_metadata: callback() | nil,
          register_client: callback() | nil,
          unregister_client: callback() | nil,
          client_registration_metadata: callback() | nil,
          update_client: callback() | nil,
          client_registration_access_token_hash: callback() | nil,
          introspection_authorize: callback() | nil,
          principal_kinds: [Attesto.PrincipalKind.t()] | callback() | nil,
          build_principal: callback() | nil,
          build_refresh_principal: callback() | nil,
          authorization_grant_id_claim: String.t() | nil,
          build_userinfo_claims: callback() | nil,
          build_credential: callback() | nil,
          build_deferred_credential: callback() | nil,
          build_id_token_claims: callback() | nil,
          client_id: callback() | nil,
          client_jwks: callback() | nil,
          client_redirect_uris: callback() | nil,
          authenticate_resource_owner: callback() | nil,
          consent: callback() | nil,
          client_public?: callback() | nil,
          client_native?: callback() | nil,
          client_requires_mtls?: callback() | nil,
          client_requires_dpop?: callback() | nil,
          client_grant_types: callback() | nil,
          issue_refresh_token?: callback() | nil,
          authorization_code_private_context: callback() | nil,
          authorization_code_completion: callback() | nil,
          authorization_code_issuance: callback() | nil,
          refresh_completion: callback() | nil,
          resolve_jwt_bearer_subject: callback() | nil,
          code_store: module() | nil,
          refresh_store: module() | nil,
          refresh_store_backend: module() | nil,
          par_store: module() | nil,
          consent_grant_store: module() | nil,
          grant_types_supported: [String.t()] | nil,
          token_endpoint_auth_methods_supported: [String.t()] | nil,
          openid_provider: boolean(),
          require_pushed_authorization_requests: boolean(),
          authorization_response_iss: boolean(),
          cors_origins: :* | :all | String.t() | [String.t()] | false | callback(),
          authorization_endpoint: String.t() | nil,
          userinfo_endpoint: String.t() | :derived | nil,
          replay_check: callback() | nil,
          nonce_store: module() | nil,
          sweep_interval_ms: pos_integer() | nil,
          schema_prefix: String.t() | nil,
          oauth_path_prefix: String.t(),
          authorize_path: String.t() | nil,
          token_path: String.t() | nil,
          par_path: String.t() | nil,
          revocation_path: String.t() | nil,
          introspection_path: String.t() | nil,
          registration_path: String.t() | nil,
          userinfo_path: String.t() | nil,
          scopes_supported: [String.t()],
          protected_resource_scopes_supported: [String.t()] | nil,
          registration_default_scope: [String.t()] | :scopes_supported | nil,
          registration_grant_types: [String.t()] | nil,
          registration_default_application_type: String.t(),
          bearer_methods_supported: [String.t()],
          claims_supported: [String.t()],
          acr_values_supported: [String.t()],
          ui_locales_supported: [String.t()],
          claims_parameter_supported: boolean(),
          require_nonce: boolean(),
          require_pkce: boolean(),
          require_https: boolean(),
          trusted_proxies: [:any | :loopback | :inet.ip_address() | String.t() | Attesto.IPAddress.cidr()],
          response_modes_supported: [String.t()],
          access_token_ttl: pos_integer(),
          id_token_ttl: pos_integer(),
          id_token_azp: :never | :always,
          userinfo_scope_claims: %{String.t() => [String.t()]},
          userinfo_always_claims: [String.t()],
          refresh_token_ttl: pos_integer(),
          refresh_token_max_lifetime: pos_integer() | nil,
          refresh_token_expiration_metadata: boolean(),
          refresh_token_rotation_grace_seconds: non_neg_integer(),
          bind_unbound_refresh_families: :reject | :configured_issuer,
          client_auth_method_validation: :runtime | :boot,
          client_secret_auth_method_policy: :strict | :observe,
          authorization_code_ttl: pos_integer(),
          par_ttl: pos_integer(),
          interaction_ttl: pos_integer(),
          pairwise_subject_salt: binary() | nil,
          client_subject_type: callback() | nil,
          client_userinfo_signed_response_alg: callback() | nil,
          interaction_browser_binding: callback() | nil,
          par_max_entries: pos_integer(),
          interaction_max_entries: pos_integer(),
          par_max_record_bytes: pos_integer(),
          device_code_max_entries: pos_integer(),
          device_code_max_entries_per_client: pos_integer(),
          dpop_enabled: boolean(),
          dpop_bound_access_tokens_required: boolean(),
          post_quantum_signatures: boolean(),
          dpop_nonce_required: boolean(),
          mtls_enabled: boolean(),
          mtls_endpoint_aliases: %{optional(String.t()) => String.t()} | nil,
          registration_enabled: boolean(),
          client_id_metadata: keyword(),
          jwt_bearer: keyword(),
          identity_chaining: keyword(),
          native_apps: keyword(),
          resource_indicators: keyword(),
          device_code_store: module() | nil,
          pre_authorized_code_store: module() | nil,
          credential_offer_store: module() | nil,
          c_nonce_store: module() | nil,
          status_list_store: module() | nil,
          presentation_session_store: module() | nil,
          verifier_encryption_keystore: module() | nil,
          credential_encryption_keystore: module() | nil,
          credential_encryption_required: boolean(),
          verifier_client_id: String.t() | nil,
          verifier_client_id_scheme: String.t() | nil,
          verifier_x5c: [binary()] | nil,
          verifier_trusted_certificates: [binary()] | nil,
          verifier_certificate_trust: callback() | nil,
          verifier_issuer_trust: {:issuer_jwks, map() | list()} | {:resolve_issuer, callback()} | nil,
          verifier_haip: boolean(),
          verifier_status_resolver: callback() | nil,
          verifier_dns: String.t() | nil,
          verifier_dc_api_origin: String.t() | nil,
          verifier_accepted_algs: [String.t()] | nil,
          presentation_response_mode: String.t(),
          credential_configurations_supported: map() | nil,
          federation_authority_hints: [String.t()] | nil,
          federation_entity_metadata: map() | nil,
          authenticate_ciba_user: callback() | nil,
          notify_ciba_user: callback() | nil,
          client_ciba_registration: callback() | nil,
          ciba_store: module() | nil,
          ciba_ping_http_client: module(),
          ciba: keyword(),
          backchannel_authentication_path: String.t() | nil,
          terminate_session: callback() | nil,
          on_invalid_id_token_hint: :reject | :terminate_session,
          render_logged_out: callback() | nil,
          render_authorization_error: callback() | nil,
          render_end_session_error: callback() | nil,
          client_post_logout_redirect_uris: callback() | nil,
          client_backchannel_logout_uri: callback() | nil,
          client_backchannel_logout_session_required: callback() | nil,
          client_frontchannel_logout_uri: callback() | nil,
          client_frontchannel_logout_session_required: callback() | nil,
          check_session_path: String.t() | nil,
          logout: keyword(),
          session_management: keyword()
        }

  # Required plain values: enforced for presence as struct fields.
  @required @enforce_keys

  # Required capabilities: each must RESOLVE (flat callback or installed
  # behaviour module), validated in `validate!/1` after construction.
  @required_capabilities [:load_client, :verify_client_secret, :load_principal]

  @doc """
  Builds and validates a config from a keyword list or map.

  Raises `ArgumentError` if a required key is missing or if a dependent key is
  absent for an enabled feature (e.g. `:register_client` when
  `:registration_enabled`, or `:cert_der` when `:mtls_enabled`).
  """
  @spec new(keyword() | map()) :: t()
  def new(opts) when is_list(opts) do
    reject_malformed_prefix_keys!(opts)
    opts |> Map.new() |> new()
  end

  def new(opts) when is_map(opts) do
    reject_legacy_global_table_prefix!()
    reject_malformed_prefix_keys!(opts)
    reject_legacy_table_prefix!(opts)
    reject_removed_body_guard!(opts)

    # Validate raw input before struct construction so malformed values are
    # still rejected even though `t()` describes only validated field types.
    validate_schema_prefix!(Map.get(opts, :schema_prefix))
    validate_refresh_expiration_metadata!(Map.get(opts, :refresh_token_expiration_metadata, false))
    validate_wallet_attestation_challenge_store!(Map.get(opts, :wallet_attestation_challenge_store))

    __MODULE__
    |> struct!(opts)
    |> apply_defaults()
    |> validate!()
  end

  # Defaults that cannot be static struct values (they call a function) or that
  # merge a host-supplied keyword list over the library's defaults.
  defp apply_defaults(%__MODULE__{} = config) do
    client_auth_enforce_fapi_alg_policy =
      case config.client_auth_enforce_fapi_alg_policy do
        nil -> is_nil(config.client_auth_signing_algs)
        value -> value
      end

    client_auth_signing_algs =
      case config.client_auth_signing_algs do
        nil -> Attesto.SigningAlg.fapi_algs()
        value -> value
      end

    request_object_policy =
      case config.request_object_policy do
        nil -> %Policy{}
        value -> value
      end

    %{
      config
      | client_auth_signing_algs: client_auth_signing_algs,
        client_auth_enforce_fapi_alg_policy: client_auth_enforce_fapi_alg_policy,
        request_object_policy: request_object_policy,
        client_id_metadata: normalize_client_id_metadata(config.client_id_metadata),
        jwt_bearer: normalize_jwt_bearer(config.jwt_bearer),
        identity_chaining: normalize_identity_chaining(config.identity_chaining),
        native_apps: normalize_native_apps(config.native_apps),
        resource_indicators: normalize_resource_indicators(config.resource_indicators),
        mtls_endpoint_aliases: normalize_mtls_endpoint_aliases(config.mtls_endpoint_aliases),
        device_authorization: normalize_device_authorization(config.device_authorization),
        ciba: normalize_ciba(config.ciba),
        logout: normalize_logout(config.logout),
        session_management: normalize_session_management(config.session_management)
    }
  end

  defp normalize_authorization_server_scopes(scopes, true) when is_list(scopes) do
    ["openid" | Enum.reject(scopes, &(&1 == "openid"))]
  end

  defp normalize_authorization_server_scopes(scopes, false) when is_list(scopes) do
    Enum.reject(scopes, &(&1 == "openid"))
  end

  defp normalize_authorization_server_scopes(scopes, _openid_provider), do: scopes

  @doc "Returns the RFC 9728 catalog without copying centrally added OIDC scopes."
  @spec protected_resource_scopes_supported(t()) :: [String.t()]
  def protected_resource_scopes_supported(%__MODULE__{
        protected_resource_scopes_supported: nil,
        scopes_supported: scopes
      }), do: scopes

  def protected_resource_scopes_supported(%__MODULE__{protected_resource_scopes_supported: scopes}), do: scopes

  @doc "Returns whether this authorization server is configured as an OpenID Provider."
  @spec openid_provider?(t()) :: boolean()
  def openid_provider?(%__MODULE__{openid_provider: enabled}), do: enabled == true

  @doc "Returns the normalized scope catalog shared by authorization-server surfaces."
  @spec effective_scopes_supported(t()) :: [String.t()]
  def effective_scopes_supported(%__MODULE__{} = config) do
    normalize_authorization_server_scopes(config.scopes_supported, config.openid_provider)
  end

  # The CIMD defaults the host's `:client_id_metadata` keyword list is merged
  # over (`draft-ietf-oauth-client-id-metadata-document-03` §9). The whole
  # feature is off by default; a host enables it with `enabled: true` and may
  # override any individual member. The merged list is what `client_id_metadata/1`
  # returns and what the resolver / discovery wiring read.
  @client_id_metadata_defaults [
    enabled: false,
    fetcher: Req,
    cache: AttestoPhoenix.ClientIdMetadata.Cache.Ecto,
    allow_loopback: false,
    max_document_bytes: 5_120,
    request_timeout_ms: 5_000,
    cache_ttl_bounds: {60, 86_400},
    require_same_origin_redirect_uri: true,
    allowed_hosts: nil,
    blocked_hosts: [],
    max_concurrent_fetches: 16,
    max_concurrent_fetches_per_host: 4,
    max_fetches_per_window: 120,
    max_fetches_per_host_per_window: 30,
    fetch_rate_window_ms: 60_000,
    failure_backoff_ms: 1_000,
    max_flow_entries: 1_024,
    max_singleflight_waiters: 32,
    cache_max_entries: 1_024,
    cache_max_record_bytes: 16_384
  ]

  defp normalize_client_id_metadata(nil), do: @client_id_metadata_defaults

  defp normalize_client_id_metadata(opts) when is_list(opts) do
    Keyword.merge(@client_id_metadata_defaults, opts)
  end

  # With the default grant list, the server advertises and accepts this grant
  # only when `jwt_bearer: [enabled: true]` (RFC 7523 §4 and ID-JAG draft -06 §7.2).
  @grant_jwt_bearer "urn:ietf:params:oauth:grant-type:jwt-bearer"
  # ID-JAG is disabled by default. The server requires client authentication,
  # limits assertions to a 300-second lifetime, and grants no authorization
  # detail types by default. For remote issuer keys it uses the SSRF-guarded
  # CIMD fetcher and cache. The server reads these defaults merged with the
  # configured `:jwt_bearer` options through `jwt_bearer/1`.
  @jwt_bearer_defaults [
    enabled: false,
    issuers: %{},
    resolve_trusted_issuer: nil,
    public_clients: :deny,
    authorization_details_types_supported: [],
    assertion_max_lifetime_seconds: 300,
    jwks_resolver: nil,
    jwks_fetcher: Req,
    jwks_cache: AttestoPhoenix.ClientIdMetadata.Cache.Ecto,
    jwks_cache_ttl_bounds: {300, 86_400},
    fetch_opts: []
  ]

  defp normalize_jwt_bearer(nil), do: @jwt_bearer_defaults

  defp normalize_jwt_bearer(opts) when is_list(opts) do
    Keyword.merge(@jwt_bearer_defaults, opts)
  end

  @identity_chaining_defaults [
    enabled: false,
    allowed_audiences: [],
    requested_token_types: ["urn:ietf:params:oauth:token-type:jwt"],
    assertion_lifetime_seconds: 60,
    authorize_target: nil
  ]

  @supported_identity_chaining_token_types [
    "urn:ietf:params:oauth:token-type:jwt",
    "urn:ietf:params:oauth:token-type:id-jag"
  ]

  defp normalize_identity_chaining(nil), do: @identity_chaining_defaults

  defp normalize_identity_chaining(opts) when is_list(opts) do
    Keyword.merge(@identity_chaining_defaults, opts)
  end

  # RFC 8252 (BCP 212) native-app profile.
  #
  # `:loopback_redirect` is an OPT-OUT, defaulting to `true`. The §7.3 loopback
  # exception follows from `:client_native?` alone, because §7.3 states it as a
  # MUST: an authorization server that refused a native client's ephemeral port
  # would be non-conformant for a client the host had already declared to be an
  # installed app. Setting it `false` forbids the exception server-wide - an
  # operator kill switch, or a deployment certifying against a profile that
  # mandates exact redirect-URI matching.
  #
  # Nothing here is what keeps the profile off by default: `:client_native?`
  # defaults to `false`, so a deployment that classifies no clients has no
  # native clients and sees the unmodified RFC 6749 rules everywhere.
  #
  # `:reject_embedded_user_agents` IS a genuine opt-in flag, defaulting to
  # `false`. Unlike the rest of the profile it is a server-wide posture rather
  # than a per-client property: it is a `User-Agent` heuristic with real false
  # positives, and it deliberately is NOT scoped to native clients, because the
  # embedding application need not be the OAuth client.
  #
  # The §8.1 PKCE and §8.4 client-authentication rules take no flag at all: they
  # are restrictions that follow from `:client_native?` alone.
  #
  # `:loopback_include_localhost` is a genuine opt-in too, defaulting to
  # `false`: §7.3's MUST is scoped to the IP literals, so extending the port
  # allowance to the `localhost` name is a deliberate interoperability decision
  # (see `Attesto.RedirectURI`), never a default.
  @native_apps_defaults [
    loopback_redirect: true,
    loopback_include_localhost: false,
    reject_embedded_user_agents: false
  ]

  defp normalize_native_apps(nil), do: @native_apps_defaults

  defp normalize_native_apps(opts) when is_list(opts) do
    Keyword.merge(@native_apps_defaults, opts)
  end

  # RFC 8707 Resource Indicators. `:allowed_resources` is the grant-agnostic
  # allowlist of resource identifiers (besides this server's own `:audience`)
  # the authorization server is willing to mint a token for. `:allowed_resources_for`
  # is an optional per-client callback `(client) -> [resource]` whose result is
  # unioned with the static list, so a deployment can scope which resources each
  # client may target. Both empty/absent by default - fail closed: with no
  # allowlist and no requested `resource`, issuance keeps the single configured
  # `:audience` (RFC 8707 backward-compatible default). `:default_resources_for`
  # is an optional `(client, scope) -> [resource]` callback consulted only when
  # a request names no resource; its result is authorized like a requested one.
  @resource_indicators_defaults [allowed_resources: [], allowed_resources_for: nil, default_resources_for: nil]

  defp normalize_resource_indicators(nil), do: @resource_indicators_defaults

  defp normalize_resource_indicators(opts) when is_list(opts) do
    Keyword.merge(@resource_indicators_defaults, opts)
  end

  # RFC 8628 device authorization grant. `enabled: true` adds `device_code` to
  # `grant_types_supported/1` only when that setting is nil, and advertises the
  # `device_authorization_endpoint` — the host MUST ALSO pass `device: true` to
  # `attesto_routes/1` to mount the endpoints, or discovery will advertise a
  # route that is not served. An explicit grant catalog must include
  # `urn:ietf:params:oauth:grant-type:device_code` when this feature is used.
  # `:verification_uri` is the URL shown to the user (defaults to the
  # issuer-derived device-verification path). `:code_ttl_seconds` and
  # `:poll_interval_seconds` are the §3.2 `expires_in` / `interval`. Off by
  # default — a host opts in and supplies a `:device_code_store`.
  @device_authorization_defaults [
    enabled: false,
    code_ttl_seconds: 600,
    poll_interval_seconds: 5,
    user_code_length: 8,
    verification_uri: nil
  ]

  defp normalize_device_authorization(nil), do: @device_authorization_defaults

  defp normalize_device_authorization(opts) when is_list(opts), do: Keyword.merge(@device_authorization_defaults, opts)

  # OpenID Connect CIBA Core 1.0. `enabled: true` adds
  # `urn:openid:params:grant-type:ciba` to `grant_types_supported/1` only when
  # that setting is nil, and advertises the `backchannel_authentication_endpoint`
  # + CIBA capability metadata — the host MUST ALSO pass `ciba: true` to
  # `attesto_routes/1` to mount the endpoint, and supply a `:ciba_store` +
  # `:authenticate_ciba_user` callback. An explicit grant catalog must include
  # the CIBA URN when this feature is used.
  # `:delivery_modes` are the advertised + enforced
  # `backchannel_token_delivery_modes_supported`. Poll and ping are implemented;
  # push is rejected at boot because this package has no push deliverer (and the
  # FAPI-CIBA profile forbids push in any case). FAPI-CIBA Draft 04 requires
  # authorization servers to accept unsigned requests unless another FAPI 2.0
  # profile requires signatures, so `:require_signed_request` defaults to
  # `false`. Set it to `true` for such a stricter profile. `:request_signing_algs`
  # bounds accepted optional or required `request` JWTs. As with client
  # assertions, `:enforce_fapi_alg_policy` defaults to true when that list is
  # omitted and false when the host supplies an explicit non-FAPI list.
  # `:login_hint_token_types_supported` advertises the ecosystem-specific
  # token types accepted by this endpoint (FAPI-CIBA Draft 04 §4.3).
  # `:expires_in_seconds` / `:max_expires_in_seconds` / `:interval_seconds` are
  # the §7.3 `expires_in` / clamp / `interval`. Off by default.
  @fapi_ciba_signing_algs Attesto.SigningAlg.fapi_algs()

  @ciba_defaults [
    enabled: false,
    delivery_modes: [:poll, :ping],
    expires_in_seconds: 120,
    max_expires_in_seconds: 600,
    interval_seconds: 5,
    require_signed_request: false,
    request_signing_algs: ["PS256", "ES256"],
    login_hint_token_types_supported: [],
    binding_message_max_length: 128,
    require_binding_message: false,
    user_code_parameter_supported: false
  ]

  defp normalize_ciba(nil), do: Keyword.put(@ciba_defaults, :enforce_fapi_alg_policy, true)

  defp normalize_ciba(opts) when is_list(opts) do
    enforce_fapi_alg_policy =
      Keyword.get(
        opts,
        :enforce_fapi_alg_policy,
        not Keyword.has_key?(opts, :request_signing_algs)
      )

    @ciba_defaults
    |> Keyword.merge(opts)
    |> Keyword.put(:enforce_fapi_alg_policy, enforce_fapi_alg_policy)
  end

  # OpenID Connect RP-Initiated Logout 1.0 + Back-Channel Logout 1.0 +
  # Front-Channel Logout 1.0. `enabled: true` mounts the end-session endpoint
  # (the host MUST ALSO pass `logout: true` to `attesto_routes/1`) and
  # advertises `end_session_endpoint` + `backchannel_logout_supported` /
  # `backchannel_logout_session_supported` and `frontchannel_logout_supported` /
  # `frontchannel_logout_session_supported`. `:session_ttl_seconds` bounds how
  # long a recorded logout session lives before the sweeper reaps it (mirror
  # the host session lifetime). `:http_client` POSTs each `logout_token` to an
  # RP's `backchannel_logout_uri`. Off by default — a host opts in and supplies
  # a `:logout_session_store` + `:terminate_session` callback.
  @logout_defaults [
    enabled: false,
    session_ttl_seconds: 86_400,
    http_client: AttestoPhoenix.BackChannelLogout.Req,
    retry_initial_delay_seconds: 30,
    retry_max_delay_seconds: 3_600
  ]

  defp normalize_logout(nil), do: @logout_defaults
  defp normalize_logout(opts) when is_list(opts), do: Keyword.merge(@logout_defaults, opts)

  # OpenID Connect Session Management 1.0. `enabled: true` advertises the
  # `check_session_iframe` (the host MUST ALSO pass `session_management: true`
  # to `attesto_routes/1` to mount it), returns `session_state` on authorization
  # responses, and maintains the JavaScript-readable OP browser-state cookie
  # (set at the authorization endpoint, cleared at the end-session endpoint).
  # `:browser_state_cookie` names that cookie; `:browser_state_cookie_max_age`
  # bounds its lifetime (mirror the host session lifetime). `:browser_state_secret`
  # is the OP-only HMAC key that makes the browser-state value OP-owned and
  # login-bound (required when enabled — see `validate_session_management!/1`).
  # The default cookie name carries the `__Host-` prefix so a sibling/parent-
  # domain origin cannot inject or shadow it. Off by default.
  @session_management_defaults [
    enabled: false,
    browser_state_cookie: "__Host-attesto_op_browser_state",
    browser_state_cookie_max_age: 86_400,
    browser_state_secret: nil
  ]

  defp normalize_session_management(nil), do: @session_management_defaults

  defp normalize_session_management(opts) when is_list(opts), do: Keyword.merge(@session_management_defaults, opts)

  @doc """
  Reads the config for `otp_app` under `key` (default `AttestoPhoenix.Config`)
  from the application environment and builds a validated config.
  """
  @spec from_otp_app(atom(), atom()) :: t()
  def from_otp_app(otp_app, key \\ __MODULE__) when is_atom(otp_app) do
    reject_legacy_global_table_prefix!()

    case Application.get_env(otp_app, key, []) do
      %__MODULE__{} = config -> validate_existing_config!(config)
      opts -> new(opts)
    end
  end

  # A struct placed directly in the application environment skips `new/1`'s
  # constructor path. Run the same full validation on it so a stale or manually
  # assembled struct cannot bypass security-critical checks (in particular the
  # Ecto successor secret and required PAR atomic-claim checks). Request-local
  # configs are intentionally not re-resolved here: they were already built by
  # the host and remain isolated through `resolve!/1`/`with_request_config/2`.
  defp validate_existing_config!(%__MODULE__{} = config) do
    validate_request_config!(config)

    config
    |> apply_defaults()
    |> validate!()
  end

  # Request-local configs are often assembled from a profile's partial options
  # and may intentionally omit unrelated defaults. Validate the prefix and
  # legacy sentinels before storing or resolving them without imposing the
  # global application's full callback contract on a request profile.
  defp validate_request_config!(%__MODULE__{} = config) do
    reject_legacy_global_table_prefix!()
    reject_malformed_prefix_keys!(config)
    reject_legacy_table_prefix!(config)
    validate_request_repo!(config.repo)
    validate_schema_prefix!(config.schema_prefix)
    config
  end

  # Request-local configs bypass the full application validation because they
  # are deliberately allowed to carry only the fields needed by that request.
  # The Ecto repository is different: allowing it to be absent or non-module
  # would make a store silently fall back to another tenant's repository.
  defp validate_request_repo!(repo) when is_atom(repo) and not is_nil(repo), do: :ok

  defp validate_request_repo!(_repo) do
    raise ArgumentError,
          "AttestoPhoenix.Config: request config must contain a valid Ecto.Repo module"
  end

  @doc """
  Resolves the validated config from the library's configured `:otp_app`.

  This is the shared resolution path for controllers that read the global
  application configuration. Configure the pointer with
  `config :attesto_phoenix, otp_app: :my_app`; the Igniter installer writes it
  together with the repo used by the bundled Ecto stores.
  """
  @spec resolve!() :: t()
  def resolve! do
    reject_legacy_global_table_prefix!()
    otp_app = Application.get_env(:attesto_phoenix, :otp_app)
    from_otp_app(otp_app, __MODULE__)
  end

  @doc "Return the bounded operation's request config, or `nil` outside one."
  @spec request_config() :: t() | nil
  def request_config do
    case Process.get(@request_config_process_key) do
      %__MODULE__{} = config -> config
      _ -> nil
    end
  end

  @doc """
  Run a conn-free callback with `config` as the request-local configuration.

  The previous process-local value is restored even if `fun` raises. This is
  useful to hosts that invoke a store outside the normal Plug request path.
  """
  @spec with_request_config(t(), (-> result)) :: result when result: var
  def with_request_config(%__MODULE__{} = config, fun) when is_function(fun, 0) do
    case Process.get(@request_config_process_key, :__attesto_missing_request_config__) do
      ^config ->
        fun.()

      previous ->
        previous_protocol =
          Process.get(@request_protocol_config_process_key, :__attesto_missing_protocol_config__)

        install_request_config(config)

        try do
          fun.()
        after
          restore_request_config(previous)
          restore_request_protocol_config(previous_protocol)
        end
    end
  end

  defp install_request_config(%__MODULE__{} = config) do
    config = validate_request_config!(config)
    Process.put(@request_config_process_key, config)
    config
  end

  @doc """
  Resolve the Ecto schema prefix for the current operation.

  A request-local config installed by `with_request_config/2` wins. Without
  one, the fallback is the validated host `AttestoPhoenix.Config` read under
  the configured `:otp_app`; this function deliberately does not consult a
  separate `config :attesto_phoenix, :table_prefix` key. In 3.0 the public
  option is `:schema_prefix`; `:table_prefix` is reserved for the internal
  accessor retained for store compatibility.
  """
  @spec table_prefix() :: String.t() | nil
  def table_prefix do
    reject_legacy_global_table_prefix!()

    case request_config() do
      %__MODULE__{} = config ->
        config.schema_prefix

      nil ->
        case Application.get_env(:attesto_phoenix, :otp_app) do
          nil ->
            nil

          otp_app when is_atom(otp_app) ->
            resolve!().schema_prefix

          _other ->
            raise ArgumentError,
                  "#{inspect(__MODULE__)} expected config :attesto_phoenix, :otp_app to be an atom"
        end
    end
  end

  @doc "Resolve the prefix from an explicit config or connection."
  @spec table_prefix(t() | Plug.Conn.t()) :: String.t() | nil
  def table_prefix(%__MODULE__{} = config) do
    if request_config() === config,
      do: config.schema_prefix,
      else: validate_request_config!(config).schema_prefix
  end

  def table_prefix(%Plug.Conn{} = conn), do: conn |> resolve!() |> table_prefix()

  defp restore_request_config(:__attesto_missing_request_config__), do: Process.delete(@request_config_process_key)

  defp restore_request_config(previous), do: Process.put(@request_config_process_key, previous)

  defp restore_request_protocol_config(:__attesto_missing_protocol_config__),
    do: Process.delete(@request_protocol_config_process_key)

  defp restore_request_protocol_config(previous), do: Process.put(@request_protocol_config_process_key, previous)

  @doc """
  Resolves the validated config installed on a request connection.

  Controllers must use this request-scoped value so a host can select a
  validated configuration per request. A missing or malformed private value is
  a pipeline wiring error and fails closed with `ArgumentError`; this function
  never falls back to application configuration.
  """
  @spec resolve!(Plug.Conn.t()) :: t()
  def resolve!(%Plug.Conn{} = conn) do
    case conn.private do
      %{attesto_phoenix_config: %__MODULE__{} = config} ->
        if request_config() === config, do: config, else: validate_request_config!(config)

      %{attesto_phoenix_config: _other} ->
        raise ArgumentError,
              "#{inspect(__MODULE__)} expected conn.private[:attesto_phoenix_config] " <>
                "to contain a validated %AttestoPhoenix.Config{}"

      _ ->
        raise ArgumentError,
              "#{inspect(__MODULE__)} expected conn.private[:attesto_phoenix_config] " <>
                "to contain %AttestoPhoenix.Config{}; wire the host pipeline that assigns it"
    end
  end

  @doc "The optional status-list fetch callback; nil selects the screened default fetcher."
  @spec verifier_status_resolver(t()) :: callback() | nil
  def verifier_status_resolver(%__MODULE__{verifier_status_resolver: callback}), do: callback

  @doc "The configured keystore used for ID-token and authorization-server signing."
  @spec keystore(t()) :: module()
  def keystore(%__MODULE__{keystore: keystore}), do: keystore

  @doc "The access-token keystore, falling back to the general server keystore."
  @spec access_token_keystore(t()) :: module()
  def access_token_keystore(%__MODULE__{access_token_keystore: nil, keystore: keystore}), do: keystore
  def access_token_keystore(%__MODULE__{access_token_keystore: keystore}), do: keystore

  @doc """
  The keystore used to sign issued Verifiable Credentials; defaults to
  `:keystore`. Configure a separate EC/ES256 keystore here to issue
  ES256-signed credentials (e.g. for HAIP) while ID tokens keep their own
  signing key.
  """
  @spec vc_keystore(t()) :: module()
  def vc_keystore(%__MODULE__{vc_keystore: nil} = config), do: keystore(config)
  def vc_keystore(%__MODULE__{vc_keystore: vc_keystore}), do: vc_keystore

  @doc "Returns the PEM used to sign issued Verifiable Credentials."
  @spec vc_signing_pem(t()) :: String.t()
  def vc_signing_pem(%__MODULE__{} = config), do: vc_keystore(config).signing_pem()

  @doc """
  The VC keystore's raw X.509 certificate-chain callback value, or `nil`.

  A list of base64 DER certificate strings stamped as the issued credential's
  JOSE `x5c` header (HAIP), sourced from the VC keystore's optional `x5c/0`
  callback. `nil` when the keystore does not provide one. Credential issuance
  validates the callback value and rejects malformed chains.
  """
  @spec vc_signing_x5c(t()) :: term()
  def vc_signing_x5c(%__MODULE__{} = config) do
    keystore = vc_keystore(config)
    if Code.ensure_loaded?(keystore) and function_exported?(keystore, :x5c, 0), do: keystore.x5c()
  end

  @doc """
  Returns the configured Ecto repository, raising when it is unset.

  A validated request-local config always wins. Without a request config, the
  host config under the configured `:otp_app` is used. A package-level `:repo`
  is retained only for legacy deployments that have no `:otp_app` pointer; it
  is never used to rescue a missing or malformed request/host config.

  `missing_message` is available for adapters that have a more specific
  existing error message; the lookup and default failure stay shared.
  """
  @spec ecto_repo!() :: module()
  def ecto_repo! do
    ecto_repo!(
      "AttestoPhoenix: no :repo configured. Set :repo on the request/host " <>
        "AttestoPhoenix.Config; legacy deployments without :otp_app may set " <>
        "config :attesto_phoenix, repo: MyApp.Repo"
    )
  end

  @spec ecto_repo!(String.t()) :: module()
  def ecto_repo!(missing_message) when is_binary(missing_message) do
    case request_config() do
      %__MODULE__{} = config ->
        request_repo!(validate_request_config!(config), missing_message)

      nil ->
        configured_repo!(missing_message)
    end
  end

  defp configured_repo!(missing_message) do
    case Application.get_env(:attesto_phoenix, :otp_app) do
      nil ->
        legacy_repo!(missing_message)

      otp_app when is_atom(otp_app) ->
        configured_otp_repo!(otp_app, missing_message)

      _other ->
        raise ArgumentError,
              "AttestoPhoenix.Config expected config :attesto_phoenix, :otp_app to be an atom"
    end
  end

  defp legacy_repo!(missing_message) do
    # This is the intentionally narrow compatibility path for 2.x-style
    # package configuration. Once an otp_app pointer exists, an absent or
    # malformed host config must fail closed rather than crossing tenants.
    case Application.get_env(:attesto_phoenix, :repo) do
      repo when is_atom(repo) and not is_nil(repo) -> repo
      _other -> raise ArgumentError, missing_message
    end
  end

  defp configured_otp_repo!(otp_app, missing_message) do
    case Application.get_env(otp_app, __MODULE__, :__attesto_missing_config__) do
      :__attesto_missing_config__ ->
        raise ArgumentError, missing_message

      %__MODULE__{} = config ->
        request_repo!(validate_existing_config!(config), missing_message)

      _opts ->
        config = from_otp_app(otp_app, __MODULE__)
        request_repo!(config, missing_message)
    end
  end

  defp request_repo!(%__MODULE__{repo: repo}, _missing_message) when is_atom(repo) and not is_nil(repo), do: repo

  defp request_repo!(_config, missing_message), do: raise(ArgumentError, missing_message)

  @doc """
  Returns the merged, defaulted Client ID Metadata Document (CIMD) options.

  This is the host's `:client_id_metadata` keyword list merged over the library
  defaults (`draft-ietf-oauth-client-id-metadata-document-03` §9), so every
  recognized member (`:enabled`, `:fetcher`, `:cache`, `:allow_loopback`,
  `:max_document_bytes`, `:request_timeout_ms`, `:cache_ttl_bounds`,
  `:require_same_origin_redirect_uri`, `:allowed_hosts`, `:blocked_hosts`) is
  always present. `AttestoPhoenix.ClientIdMetadata.Resolver` and the discovery
  wiring read the feature's configuration through this helper rather than
  reaching into the struct field directly.
  """
  @spec client_id_metadata(t()) :: keyword()
  def client_id_metadata(%__MODULE__{client_id_metadata: opts}), do: opts

  @doc """
  Returns `true` iff Client ID Metadata Document support is enabled.

  The feature is off unless the host sets `client_id_metadata: [enabled: true]`.
  Discovery advertises `client_id_metadata_document_supported` and the
  authorization endpoint resolves a CIMD `client_id` URL only when this is
  `true`.
  """
  @spec client_id_metadata_enabled?(t()) :: boolean()
  def client_id_metadata_enabled?(%__MODULE__{} = config) do
    config |> client_id_metadata() |> Keyword.get(:enabled, false) == true
  end

  @doc """
  Returns the merged, defaulted Identity Assertion JWT Authorization Grant
  (ID-JAG / `jwt-bearer`) options.

  The merged options control issuer trust, public-client eligibility, assertion
  lifetime, granted authorization detail types, and remote key lookup. See
  `AttestoPhoenix.AuthorizationServer.JwtBearer` and the ID-JAG guide.
  """
  @spec jwt_bearer(t()) :: keyword()
  def jwt_bearer(%__MODULE__{jwt_bearer: opts}), do: opts

  @doc false
  @spec jwt_bearer_authorization_details_types(t()) :: [String.t()]
  def jwt_bearer_authorization_details_types(%__MODULE__{} = config) do
    if jwt_bearer_enabled?(config) and @grant_jwt_bearer in grant_types_supported(config),
      do: Keyword.get(jwt_bearer(config), :authorization_details_types_supported, []),
      else: []
  end

  @doc """
  Returns the merged, defaulted RFC 8252 native-app profile options, so every
  recognized member (`:loopback_redirect`, `:loopback_include_localhost`,
  `:reject_embedded_user_agents`) is always present.
  """
  @spec native_apps(t()) :: keyword()
  def native_apps(%__MODULE__{native_apps: opts}), do: opts

  @doc """
  Application type used only for registration requests that omit the member.
  """
  @spec registration_default_application_type(t()) :: String.t()
  def registration_default_application_type(%__MODULE__{registration_default_application_type: type}), do: type

  @doc """
  Legacy refresh-family issuer migration policy. Strict rejection is the default.
  """
  @spec bind_unbound_refresh_families(t()) :: :reject | :configured_issuer
  def bind_unbound_refresh_families(%__MODULE__{bind_unbound_refresh_families: policy}), do: policy

  @doc """
  Declared persistence backend for refresh migration and Ecto configuration checks.

  The direct Ecto store resolves automatically. Wrappers declare
  `refresh_store_backend: AttestoPhoenix.Store.EctoRefreshStore`; token
  operations continue to use the configured `:refresh_store` wrapper.
  """
  @spec refresh_store_backend(t()) :: module() | nil
  def refresh_store_backend(%__MODULE__{refresh_store: EctoRefreshStore}), do: EctoRefreshStore
  def refresh_store_backend(%__MODULE__{refresh_store_backend: backend}), do: backend

  @doc """
  Whether missing registered-method configuration is rejected at boot.
  """
  @spec client_auth_method_validation(t()) :: :runtime | :boot
  def client_auth_method_validation(%__MODULE__{client_auth_method_validation: policy}), do: policy

  @doc """
  Whether Basic/POST transport mismatches are enforced or observed during migration.
  """
  @spec client_secret_auth_method_policy(t()) :: :strict | :observe
  def client_secret_auth_method_policy(%__MODULE__{client_secret_auth_method_policy: policy}), do: policy

  @doc """
  Returns `true` unless the host has forbidden RFC 8252 §7.3 loopback interface
  redirection server-wide with `native_apps: [loopback_redirect: false]`.

  This is an opt-OUT: §7.3 states the port allowance as a MUST, so it follows
  from a client being marked native (`:client_native?`, itself defaulting to
  `false`) rather than from a second flag. Even enabled, the exception applies
  only to a native client and only to `http://127.0.0.1/...` /
  `http://[::1]/...` redirect URIs; see
  `AttestoPhoenix.AuthorizationServer.RequestPolicy.redirect_uri_matching/2` and
  `Attesto.RedirectURI`.
  """
  @spec native_app_loopback_redirect?(t()) :: boolean()
  def native_app_loopback_redirect?(%__MODULE__{} = config) do
    # Strict `== true`, matching every other flag reader in this module. The
    # default is what differs (absent means enabled, because §7.3 is a MUST) -
    # NOT the parsing. A value that is neither `true` nor `false` never reaches
    # here through `new/1`, which refuses it at boot; should one arrive on a
    # struct built by hand, it disables the relaxation rather than granting it.
    config |> native_apps() |> Keyword.get(:loopback_redirect, true) == true
  end

  @doc """
  The redirect-URI matching mode a loopback-capable client gets: RFC 8252 §7.3
  port flexibility for the IP literals, widened to the bare `localhost` name
  iff the host opted in with `native_apps: [loopback_include_localhost: true]`.

  This resolves WHICH loopback mode applies, not WHETHER one does - the caller
  (`AttestoPhoenix.AuthorizationServer.RequestPolicy.redirect_uri_matching/2`)
  still gates on the client being native (or a CIMD document declaring a
  loopback redirect URI) and on `native_app_loopback_redirect?/1`, and resolves
  `:exact` when either gate refuses.
  """
  @spec native_app_loopback_matching(t()) :: Attesto.RedirectURI.matching()
  def native_app_loopback_matching(%__MODULE__{} = config) do
    if config |> native_apps() |> Keyword.get(:loopback_include_localhost, false) == true do
      :exact_allow_loopback_port_including_localhost
    else
      :exact_allow_loopback_port
    end
  end

  @doc """
  Returns `true` iff the authorization endpoint should refuse requests that
  appear to come from an embedded user agent (RFC 8252 §8.12).

  Off unless the host sets `native_apps: [reject_embedded_user_agents: true]`.
  The detection is a heuristic; see
  `AttestoPhoenix.RequestContext.embedded_user_agent?/1`.
  """
  @spec reject_embedded_user_agents?(t()) :: boolean()
  def reject_embedded_user_agents?(%__MODULE__{} = config) do
    config |> native_apps() |> Keyword.get(:reject_embedded_user_agents, false) == true
  end

  @doc """
  Returns the merged, defaulted RFC 8707 Resource Indicators options
  (`:allowed_resources`, `:allowed_resources_for`, `:default_resources_for`).
  """
  @spec resource_indicators(t()) :: keyword()
  def resource_indicators(%__MODULE__{resource_indicators: opts}), do: opts

  @doc """
  The set of resource identifiers this authorization server will mint a token
  for, for `client` (RFC 8707 §2.2).

  Composes the server's own `:audience` (always served), the static
  `resource_indicators: [allowed_resources: [...]]` list, and the per-client
  `:allowed_resources_for` callback's result. A requested `resource` is honored
  only when it appears here; anything else is `invalid_target`.
  """
  @spec allowed_resources(t(), term()) :: [String.t()]
  def allowed_resources(%__MODULE__{} = config, client) do
    static = static_allowed_resources(config)
    host_client = ClientIdMetadata.host_client(client)
    per_client = config |> resource_indicators() |> per_client_allowed_resources(host_client)

    (static ++ per_client)
    |> Enum.filter(&ResourceIndicator.valid_indicator?/1)
    |> Enum.uniq()
  end

  @doc """
  The configured default audience plus static RFC 8707 resource identifiers.

  Unlike `allowed_resources/2`, this does not invoke the per-client issuance
  callback. It is the safe fallback when no verified original OAuth client is
  available, including malformed or legacy tokens during introspection.
  """
  @spec static_allowed_resources(t()) :: [String.t()]
  def static_allowed_resources(%__MODULE__{} = config) do
    static = config |> resource_indicators() |> Keyword.get(:allowed_resources, []) |> List.wrap()

    (List.wrap(config.audience) ++ static)
    |> Enum.filter(&ResourceIndicator.valid_indicator?/1)
    |> Enum.uniq()
  end

  @doc """
  The resource identifiers the host chose for a request that names none.

  Invokes the `resource_indicators: [default_resources_for: callback]`
  callback with the client and the effective `scope`. Returns `[]` when no
  callback is configured. The result is not authorized here: callers pass it
  through the same RFC 8707 checks as a requested `resource`. Raises
  `RuntimeError` when the callback returns anything but a list.
  """
  @spec default_resources(t(), term(), [String.t()]) :: [term()]
  def default_resources(%__MODULE__{} = config, client, scope) when is_list(scope) do
    config
    |> resource_indicators()
    |> Keyword.get(:default_resources_for)
    |> case do
      nil ->
        []

      callback ->
        case Callback.invoke(callback, [ClientIdMetadata.host_client(client), scope]) do
          resources when is_list(resources) ->
            resources

          _unexpected ->
            raise RuntimeError,
                  "AttestoPhoenix.Config :resource_indicators :default_resources_for callback violated its return contract"
        end
    end
  end

  @doc """
  Whether a `resource_indicators: [default_resources_for: callback]` is configured.
  """
  @spec default_resources_configured?(t()) :: boolean()
  def default_resources_configured?(%__MODULE__{} = config) do
    not is_nil(config |> resource_indicators() |> Keyword.get(:default_resources_for))
  end

  defp per_client_allowed_resources(opts, client) do
    case Keyword.get(opts, :allowed_resources_for) do
      nil -> []
      callback -> callback |> Callback.invoke([client], []) |> List.wrap()
    end
  end

  @doc """
  The merged, defaulted OAuth Identity and Authorization Chaining Across Domains
  (RFC 10092) options.
  """
  @spec identity_chaining(t()) :: keyword()
  def identity_chaining(%__MODULE__{identity_chaining: opts}), do: opts

  @doc """
  Returns `true` iff Trust Domain A identity-chaining ID-JAG issuance is enabled
  (`identity_chaining: [enabled: true, ...]`).
  """
  @spec identity_chaining_enabled?(t()) :: boolean()
  def identity_chaining_enabled?(%__MODULE__{} = config) do
    config |> identity_chaining() |> Keyword.get(:enabled, false) == true
  end

  @doc """
  Returns `true` iff the Identity Assertion JWT Authorization Grant (ID-JAG /
  `jwt-bearer`) is enabled.

  The feature is off unless the host sets `jwt_bearer: [enabled: true, ...]`.
  When enabled and `grant_types_supported` is nil,
  `urn:ietf:params:oauth:grant-type:jwt-bearer` is added to
  `grant_types_supported/1` (so both discovery and the token endpoint honour it).
  An explicit grant catalog must include that URN when this feature is used.
  """
  @spec jwt_bearer_enabled?(t()) :: boolean()
  def jwt_bearer_enabled?(%__MODULE__{} = config) do
    config |> jwt_bearer() |> Keyword.get(:enabled, false) == true
  end

  @doc "The merged, defaulted RFC 8628 device-authorization options."
  @spec device_authorization(t()) :: keyword()
  def device_authorization(%__MODULE__{device_authorization: opts}), do: opts

  @doc """
  Returns `true` iff the RFC 8628 device authorization grant is enabled
  (`device_authorization: [enabled: true]`). When enabled, `device_code` is
  added to `grant_types_supported/1` only when that setting is nil, and the
  `device_authorization_endpoint` is advertised. An explicit grant catalog
  must include `urn:ietf:params:oauth:grant-type:device_code`.
  """
  @spec device_authorization_enabled?(t()) :: boolean()
  def device_authorization_enabled?(%__MODULE__{} = config) do
    config |> device_authorization() |> Keyword.get(:enabled, false) == true
  end

  @doc "The configured `Attesto.DeviceCodeStore` module, or `nil`."
  @spec device_code_store(t()) :: module() | nil
  def device_code_store(%__MODULE__{device_code_store: store}), do: store

  @doc "The configured `Attesto.PreAuthorizedCodeStore` module, or `nil`."
  @spec pre_authorized_code_store(t()) :: module() | nil
  def pre_authorized_code_store(%__MODULE__{pre_authorized_code_store: store}), do: store

  @doc "The configured `Attesto.CredentialOfferStore` module, or `nil`."
  @spec credential_offer_store(t()) :: module() | nil
  def credential_offer_store(%__MODULE__{credential_offer_store: store}), do: store

  @doc "The configured `Attesto.CNonceStore` module, or `nil`."
  @spec c_nonce_store(t()) :: module() | nil
  def c_nonce_store(%__MODULE__{c_nonce_store: store}), do: store

  @doc "The configured `Attesto.StatusListStore` module, or `nil`."
  @spec status_list_store(t()) :: module() | nil
  def status_list_store(%__MODULE__{status_list_store: store}), do: store

  @doc "The configured `Attesto.PresentationSessionStore` module, or `nil`."
  @spec presentation_session_store(t()) :: module() | nil
  def presentation_session_store(%__MODULE__{presentation_session_store: store}), do: store

  @doc "The dedicated EC P-256 keystore for encrypted OID4VP responses, or `nil`."
  @spec verifier_encryption_keystore(t()) :: module() | nil
  def verifier_encryption_keystore(%__MODULE__{verifier_encryption_keystore: keystore}), do: keystore

  @doc "The EC P-256 keystore for OID4VCI Credential Request and Response encryption, or `nil`."
  @spec credential_encryption_keystore(t()) :: module() | nil
  def credential_encryption_keystore(%__MODULE__{credential_encryption_keystore: keystore}), do: keystore

  @doc "Whether OID4VCI Credential Request and Response encryption is mandatory (default `false`)."
  @spec credential_encryption_required(t()) :: boolean()
  def credential_encryption_required(%__MODULE__{credential_encryption_required: required}), do: required

  @doc "The verifier client identifier used as the OID4VP presentation audience."
  @spec verifier_client_id(t()) :: String.t() | nil
  def verifier_client_id(%__MODULE__{verifier_client_id: client_id}), do: client_id

  @doc "The OID4VP verifier client-id scheme, or `nil` for the default behavior."
  @spec verifier_client_id_scheme(t()) :: String.t() | nil
  def verifier_client_id_scheme(%__MODULE__{verifier_client_id_scheme: scheme}), do: scheme

  @doc "The verifier certificate chain as DER binaries, leaf first."
  @spec verifier_x5c(t()) :: [binary()] | nil
  def verifier_x5c(%__MODULE__{verifier_x5c: x5c}), do: x5c

  @doc "The issuer trust anchors as DER certificates, or `nil` for key-based trust."
  @spec verifier_trusted_certificates(t()) :: [binary()] | nil
  def verifier_trusted_certificates(%__MODULE__{verifier_trusted_certificates: anchors}), do: anchors

  @doc "The optional host policy applied after core certificate validation."
  @spec verifier_certificate_trust(t()) :: callback() | nil
  def verifier_certificate_trust(%__MODULE__{verifier_certificate_trust: callback}), do: callback

  @doc "Whether to enforce HAIP certificate restrictions (default `true`)."
  @spec verifier_haip(t()) :: boolean()
  def verifier_haip(%__MODULE__{verifier_haip: haip}), do: haip

  @doc "The default issuer keys or resolver used when no per-request trust is supplied."
  @spec verifier_issuer_trust(t()) :: {:issuer_jwks, map() | list()} | {:resolve_issuer, callback()} | nil
  def verifier_issuer_trust(%__MODULE__{verifier_issuer_trust: trust}), do: trust

  @doc "The configured DC API page origin; never derived from HTTP input."
  @spec verifier_dc_api_origin(t()) :: String.t() | nil
  def verifier_dc_api_origin(%__MODULE__{verifier_dc_api_origin: origin}), do: origin

  @doc "Accepted credential issuer algorithms, forwarded to core as `:accepted_algs`."
  @spec verifier_accepted_algs(t()) :: [String.t()] | nil
  def verifier_accepted_algs(%__MODULE__{verifier_accepted_algs: algs}), do: algs

  @doc "The dNSName advertised by an `x509_san_dns` verifier."
  @spec verifier_dns(t()) :: String.t() | nil
  def verifier_dns(%__MODULE__{verifier_dns: dns}), do: dns

  @doc "The OID4VP direct-post response mode advertised to wallets."
  @spec presentation_response_mode(t()) :: String.t()
  def presentation_response_mode(%__MODULE__{presentation_response_mode: mode}), do: mode

  @doc "The configured OID4VCI credential-configuration catalog, or `nil`."
  @spec credential_configurations_supported(t()) :: map() | nil
  def credential_configurations_supported(%__MODULE__{credential_configurations_supported: configurations}),
    do: configurations

  @doc "The OpenID Federation superior entity identifiers, or `nil`."
  @spec federation_authority_hints(t()) :: [String.t()] | nil
  def federation_authority_hints(%__MODULE__{federation_authority_hints: authority_hints}), do: authority_hints

  @doc "The OpenID Federation entity-type metadata map, or `nil`."
  @spec federation_entity_metadata(t()) :: map() | nil
  def federation_entity_metadata(%__MODULE__{federation_entity_metadata: metadata}), do: metadata

  @doc "The configured authorization-grant ID access-token claim, or `nil` when disabled."
  @spec authorization_grant_id_claim(t()) :: String.t() | nil
  def authorization_grant_id_claim(%__MODULE__{authorization_grant_id_claim: claim}), do: claim

  @doc """
  The RFC 8628 §3.2 verification URI shown to the user: the configured
  `device_authorization: [verification_uri: ...]` override, otherwise the
  issuer-derived device-verification endpoint URL.
  """
  @spec device_verification_uri(t()) :: String.t()
  def device_verification_uri(%__MODULE__{} = config) do
    config
    |> device_authorization()
    |> Keyword.get(:verification_uri)
    |> case do
      uri when is_binary(uri) and uri != "" -> uri
      _ -> device_verification_endpoint_url(config)
    end
  end

  @doc "The merged, defaulted OpenID Connect CIBA options."
  @spec ciba(t()) :: keyword()
  def ciba(%__MODULE__{ciba: opts}), do: opts

  @doc """
  Returns `true` iff OpenID Connect CIBA is enabled (`ciba: [enabled: true]`).
  When enabled and `grant_types_supported` is nil,
  `urn:openid:params:grant-type:ciba` is added to `grant_types_supported/1` and
  the `backchannel_authentication_endpoint` + CIBA capability metadata are
  advertised. An explicit grant catalog must include the CIBA URN. The host
  MUST ALSO pass `ciba: true` to `attesto_routes/1` to mount the endpoint.
  """
  @spec ciba_enabled?(t()) :: boolean()
  def ciba_enabled?(%__MODULE__{} = config) do
    config |> ciba() |> Keyword.get(:enabled, false) == true
  end

  @doc "The configured `Attesto.CIBAStore` module, or `nil`."
  @spec ciba_store(t()) :: module() | nil
  def ciba_store(%__MODULE__{ciba_store: store}), do: store

  @doc "The advertised + enforced CIBA modes (`:poll`/`:ping`; `:push` is rejected at boot)."
  @spec ciba_delivery_modes(t()) :: [:poll | :ping]
  def ciba_delivery_modes(%__MODULE__{} = config) do
    config |> ciba() |> Keyword.get(:delivery_modes, [:poll, :ping])
  end

  @doc "The module implementing `AttestoPhoenix.CIBAPing` for ping-mode delivery."
  @spec ciba_ping_http_client(t()) :: module()
  def ciba_ping_http_client(%__MODULE__{ciba_ping_http_client: mod}), do: mod

  @doc """
  The client's registered CIBA metadata (CIBA Core §4), resolved from the host
  `:client_ciba_registration` callback (or the `AttestoPhoenix.ClientStore`
  behaviour), as a map with `:token_delivery_mode` (`:poll` | `:ping` | `:push`),
  `:client_notification_endpoint`, `:request_signing_alg`, and
  `:user_code_parameter`. A non-nil `:request_signing_alg` requires every
  request from that client to be signed with exactly that algorithm; when it
  is absent or `nil`, signed requests are rejected. A client the host does not
  register for CIBA resolves to `%{}` (the core then treats it as
  `unauthorized_client`).
  """
  @spec client_ciba_registration(t(), term()) :: map()
  def client_ciba_registration(%__MODULE__{} = config, client) do
    case resolve_callback(config, :client_ciba_registration) do
      nil -> %{}
      cb -> cb |> Callback.invoke([client], %{}) |> normalize_ciba_registration()
    end
  end

  defp normalize_ciba_registration(map) when is_map(map), do: map
  defp normalize_ciba_registration(nil), do: %{}

  defp normalize_ciba_registration(_other) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :client_ciba_registration callback must return a map or nil"
  end

  @doc "The merged, defaulted OpenID Connect logout (RP-Initiated + Back-Channel) options."
  @spec logout(t()) :: keyword()
  def logout(%__MODULE__{logout: opts}), do: opts

  @doc false
  @spec logout_retry_delay_seconds(t() | nil, non_neg_integer()) :: pos_integer()
  def logout_retry_delay_seconds(config, attempts) when is_integer(attempts) and attempts >= 0 do
    opts = if match?(%__MODULE__{}, config), do: logout(config), else: @logout_defaults
    initial = Keyword.fetch!(opts, :retry_initial_delay_seconds)
    maximum = Keyword.fetch!(opts, :retry_max_delay_seconds)
    doublings = attempts |> max(1) |> Kernel.-(1) |> min(31)

    min(initial * Integer.pow(2, doublings), maximum)
  end

  @doc """
  Returns `true` iff OpenID Connect logout is enabled (`logout: [enabled: true]`).
  When enabled, the `end_session_endpoint` is advertised and (with a
  `:logout_session_store` wired) Back-Channel Logout is supported. The host MUST
  ALSO pass `logout: true` to `attesto_routes/1` to mount the endpoint.
  """
  @spec logout_enabled?(t()) :: boolean()
  def logout_enabled?(%__MODULE__{} = config) do
    config |> logout() |> Keyword.get(:enabled, false) == true
  end

  @doc "The configured `Attesto.LogoutSessionStore` module (Back-Channel Logout), or `nil`."
  @spec logout_session_store(t()) :: module() | nil
  def logout_session_store(%__MODULE__{logout_session_store: store}), do: store

  @doc "How long a recorded back-channel-logout session lives before it is swept, in seconds."
  @spec logout_session_ttl_seconds(t()) :: pos_integer()
  def logout_session_ttl_seconds(%__MODULE__{} = config) do
    config |> logout() |> Keyword.get(:session_ttl_seconds, 86_400)
  end

  @doc "The module that POSTs a `logout_token` to a Relying Party's `backchannel_logout_uri`."
  @spec backchannel_logout_http(t()) :: module()
  def backchannel_logout_http(%__MODULE__{} = config) do
    config |> logout() |> Keyword.get(:http_client, AttestoPhoenix.BackChannelLogout.Req)
  end

  @doc """
  Returns `true` iff Back-Channel Logout is supported — logout is enabled AND a
  `:logout_session_store` is wired (advertised as `backchannel_logout_supported`,
  Back-Channel Logout 1.0 §2.1).
  """
  @spec backchannel_logout_supported?(t()) :: boolean()
  def backchannel_logout_supported?(%__MODULE__{} = config) do
    logout_enabled?(config) and not is_nil(logout_session_store(config))
  end

  @doc """
  Returns `true` iff the OP includes `sid` in its logout tokens (advertised as
  `backchannel_logout_session_supported`, Back-Channel Logout 1.0 §2.1). attesto
  always asserts `sid` when the session supplies one, so this tracks
  `backchannel_logout_supported?/1`.
  """
  @spec backchannel_logout_session_supported?(t()) :: boolean()
  def backchannel_logout_session_supported?(%__MODULE__{} = config), do: backchannel_logout_supported?(config)

  @doc """
  The Relying Party's registered `post_logout_redirect_uris` (RP-Initiated
  Logout 1.0 §2): the `:client_post_logout_redirect_uris` callback's result, or
  `[]` when the host wires none (so an unvalidatable `post_logout_redirect_uri`
  is always refused).
  """
  @spec client_post_logout_redirect_uris(t(), term()) :: [String.t()]
  def client_post_logout_redirect_uris(%__MODULE__{} = config, client) do
    case resolve_callback(config, :client_post_logout_redirect_uris) do
      nil -> []
      cb -> cb |> Callback.invoke([client], []) |> List.wrap() |> Enum.filter(&is_binary/1)
    end
  end

  @doc """
  The Relying Party's registered `backchannel_logout_uri` (Back-Channel Logout
  1.0 §2.2), or `nil` when the client is not back-channel-logout capable (so no
  logout session is recorded and no token is fanned out to it).

  The URI is also fail-closed against server-side request forgery: the OP POSTs
  a `logout_token` to it, so a non-`https` URL, one carrying userinfo/a fragment,
  or one whose host is a loopback / private / link-local / unique-local literal
  (e.g. `127.0.0.1`, `10.x`, `169.254.169.254`, `localhost`) is treated as
  absent. A registered URL that resolves to an internal address only via DNS is a
  residual risk the host's egress controls own.
  """
  @spec client_backchannel_logout_uri(t(), term()) :: String.t() | nil
  def client_backchannel_logout_uri(%__MODULE__{} = config, client) do
    with cb when not is_nil(cb) <- resolve_callback(config, :client_backchannel_logout_uri),
         uri when is_binary(uri) and uri != "" <- Callback.invoke(cb, [client], nil),
         true <- safe_backchannel_uri?(uri) do
      uri
    else
      _ -> nil
    end
  end

  # Back-Channel Logout 1.0 §3 requires `backchannel_logout_uri` to be https. We
  # additionally reject userinfo/fragment and obviously-internal literal hosts so
  # the fan-out POST cannot be aimed at loopback, RFC 1918, link-local (incl. the
  # cloud metadata address), or ULA ranges.
  defp safe_backchannel_uri?(uri) do
    case URI.new(uri) do
      {:ok, %URI{scheme: "https", host: host, userinfo: nil, fragment: nil}}
      when is_binary(host) and host != "" ->
        not blocked_logout_host?(host)

      _ ->
        false
    end
  end

  defp blocked_logout_host?(host) do
    case HostPolicy.canonicalize(host) do
      {:ok, canonical} ->
        canonical == "localhost" or String.ends_with?(canonical, ".localhost") or
          HostPolicy.special_use_literal?(canonical)

      {:error, :invalid_host} ->
        true
    end
  end

  @doc """
  The Relying Party's `backchannel_logout_session_required` (Back-Channel Logout
  1.0 §2.2): whether its logout token MUST carry `sid`. Defaults to `false`.
  """
  @spec client_backchannel_logout_session_required(t(), term()) :: boolean()
  def client_backchannel_logout_session_required(%__MODULE__{} = config, client) do
    config
    |> resolve_callback(:client_backchannel_logout_session_required)
    |> Callback.invoke_boolean([client], false, :client_backchannel_logout_session_required)
  end

  @doc """
  Returns `true` iff Front-Channel Logout is supported — logout is enabled AND a
  `:logout_session_store` is wired (advertised as `frontchannel_logout_supported`,
  Front-Channel Logout 1.0 §3). The store is what lets the end-session endpoint
  enumerate the RPs whose `frontchannel_logout_uri` the logout page must render.
  """
  @spec frontchannel_logout_supported?(t()) :: boolean()
  def frontchannel_logout_supported?(%__MODULE__{} = config) do
    logout_enabled?(config) and not is_nil(logout_session_store(config))
  end

  @doc """
  Returns `true` iff the OP passes `iss`/`sid` query parameters on the rendered
  `frontchannel_logout_uri` (advertised as `frontchannel_logout_session_supported`,
  Front-Channel Logout 1.0 §3). attesto always includes both whenever the
  session's `sid` is known, so this tracks `frontchannel_logout_supported?/1`.
  """
  @spec frontchannel_logout_session_supported?(t()) :: boolean()
  def frontchannel_logout_session_supported?(%__MODULE__{} = config), do: frontchannel_logout_supported?(config)

  @doc """
  The Relying Party's registered `frontchannel_logout_uri` (Front-Channel
  Logout 1.0 §2), or `nil` when the client is not front-channel-logout capable
  (so no iframe is rendered for it on the logout page).

  The URI is rendered as an `<iframe src>` on the OP's HTTPS logout page, so a
  non-`https` URL (which browsers would block as mixed content, and which §2
  only permits for confidential clients), one carrying userinfo, or one with no
  host is treated as absent (fail closed).
  """
  @spec client_frontchannel_logout_uri(t(), term()) :: String.t() | nil
  def client_frontchannel_logout_uri(%__MODULE__{} = config, client) do
    with cb when not is_nil(cb) <- resolve_callback(config, :client_frontchannel_logout_uri),
         uri when is_binary(uri) and uri != "" <- Callback.invoke(cb, [client], nil),
         true <- safe_frontchannel_uri?(uri) do
      uri
    else
      _ -> nil
    end
  end

  # Front-Channel Logout 1.0 §2: the frontchannel_logout_uri SHOULD be https
  # (and the OP's logout page is https, so an http iframe would be blocked as
  # mixed content anyway). Loaded by the End-User's browser — not an OP-side
  # request — so no internal-address screening applies, unlike the back-channel
  # POST target.
  defp safe_frontchannel_uri?(uri) do
    case URI.new(uri) do
      {:ok, %URI{scheme: "https", host: host, userinfo: nil}}
      when is_binary(host) and host != "" ->
        true

      _ ->
        false
    end
  end

  @doc """
  The Relying Party's `frontchannel_logout_session_required` (Front-Channel
  Logout 1.0 §2): whether the rendered logout URI must carry `iss` and `sid`
  query parameters. Defaults to `false`.
  """
  @spec client_frontchannel_logout_session_required(t(), term()) :: boolean()
  def client_frontchannel_logout_session_required(%__MODULE__{} = config, client) do
    config
    |> resolve_callback(:client_frontchannel_logout_session_required)
    |> Callback.invoke_boolean([client], false, :client_frontchannel_logout_session_required)
  end

  @doc "The merged, defaulted OpenID Connect Session Management 1.0 options."
  @spec session_management(t()) :: keyword()
  def session_management(%__MODULE__{session_management: opts}), do: opts

  @doc """
  Returns `true` iff OpenID Connect Session Management 1.0 is enabled
  (`session_management: [enabled: true]`). When enabled, the discovery document
  advertises `check_session_iframe`, the authorization endpoint returns
  `session_state` on authorization responses, and the OP browser-state cookie
  is maintained. The host MUST ALSO pass `session_management: true` to
  `attesto_routes/1` to mount the iframe endpoint.
  """
  @spec session_management_enabled?(t()) :: boolean()
  def session_management_enabled?(%__MODULE__{} = config) do
    config |> session_management() |> Keyword.get(:enabled, false) == true
  end

  @doc """
  The name of the JavaScript-readable OP browser-state cookie (Session
  Management 1.0 §3.2). The `check_session_iframe` script reads it, so it is
  set without `HttpOnly` (and with `SameSite=None; Secure`, since the iframe is
  embedded cross-site).
  """
  @spec browser_state_cookie(t()) :: String.t()
  def browser_state_cookie(%__MODULE__{} = config) do
    config
    |> session_management()
    |> Keyword.get(:browser_state_cookie, "__Host-attesto_op_browser_state")
  end

  @doc "The OP browser-state cookie lifetime, in seconds."
  @spec browser_state_cookie_max_age(t()) :: pos_integer()
  def browser_state_cookie_max_age(%__MODULE__{} = config) do
    config |> session_management() |> Keyword.get(:browser_state_cookie_max_age, 86_400)
  end

  @doc """
  The OP-only HMAC key for the browser-state value (Session Management 1.0
  §3.2). It makes the value OP-owned (an injected/forged cookie cannot verify)
  and login-bound (a re-auth / account switch rotates it). Required when session
  management is enabled — validated at build time by `new/1`.
  """
  @spec browser_state_secret(t()) :: binary() | nil
  def browser_state_secret(%__MODULE__{} = config) do
    config |> session_management() |> Keyword.get(:browser_state_secret)
  end

  @doc """
  Returns the configured single-use consent-grant store module, or `nil`.

  The store implements `AttestoPhoenix.ConsentGrantStore` (the RFC 6749 §4.1.1
  request-bound consent primitive). There is no default: the library renders no
  consent screen, so a host wires `:consent_grant_store` only when it adopts the
  primitive (typically `AttestoPhoenix.Store.EctoConsentGrantStore`). A host's
  consent UI and its `:consent` callback read it through this helper.
  """
  @spec consent_grant_store(t()) :: module() | nil
  def consent_grant_store(%__MODULE__{consent_grant_store: store}), do: store

  @doc """
  The scope a dynamically registered client is assigned when its registration
  request omits `scope` (RFC 7591 §2: the authorization server MAY register a
  default scope). Resolves the `:registration_default_scope` setting to a
  concrete list:

    * `:scopes_supported` — every scope in the effective authorization-server
      catalog.
    * a list of scope strings — that explicit default (the registration layer
      still rejects any member outside the effective catalog).
    * `nil` (the default) — no defaulting; a scopeless registration stays
      scopeless (fail-closed).

  Returns the resolved list, or `nil` when no default applies.
  """
  @spec registration_default_scope(t()) :: [String.t()] | nil
  def registration_default_scope(%__MODULE__{registration_default_scope: setting} = config) do
    case setting do
      :scopes_supported -> config |> effective_scopes_supported() |> scope_list_or_nil()
      list when is_list(list) -> scope_list_or_nil(list)
      _ -> nil
    end
  end

  defp scope_list_or_nil(list) do
    case Enum.filter(list, &is_binary/1) do
      [] -> nil
      scopes -> scopes
    end
  end

  # RFC 7591 §2: the grants an unauthenticated registrant may claim without host
  # opt-in. Each puts a resource owner's approval between the new client and a
  # token. client_credentials, JWT bearer, token exchange and CIBA do not (CIBA
  # lets the client start authentication for any user it can name), so a host
  # lists them in `:registration_grant_types` behind its own admission control.
  @default_registration_grant_types [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code"
  ]

  @doc """
  The grant types a dynamic registration (RFC 7591 §2) may request.

  Resolves `:registration_grant_types`: an explicit list is returned as
  configured (validated at boot to be a subset of `grant_types_supported/1`);
  `nil` (the default) resolves to the supported grants in which a resource
  owner approves the client: `authorization_code`, `refresh_token`, and the
  RFC 8628 device grant.
  """
  @spec registration_grant_types(t()) :: [String.t()]
  def registration_grant_types(%__MODULE__{registration_grant_types: list}) when is_list(list), do: list

  def registration_grant_types(%__MODULE__{} = config) do
    supported = grant_types_supported(config)
    Enum.filter(@default_registration_grant_types, &(&1 in supported))
  end

  @doc """
  Derives the `Attesto.Config` consumed by the protocol layer from this config.

  The protocol layer owns only the claim-level policy (`:issuer`, `:audience`,
  `:keystore`, the principal kinds, and the default access-token lifetime). The
  refresh/code TTLs and the DPoP/mTLS feature toggles are read directly from
  this struct by the controllers and plugs, so they are not duplicated into the
  `Attesto.Config`.

  During `with_request_config/2`, the configured `:principal_kinds` list or
  callback and the resulting core config are resolved once and cached for that
  request process. Outside a request scope, or when `extra` is non-empty, a
  fresh core config is built. An explicit `extra` value still wins over the
  derived values. Any other `Attesto.Config.new/1` option may be supplied as
  `extra`; those options are merged over the values derived here.
  """
  @spec to_attesto_config(t(), keyword()) :: Attesto.Config.t()
  def to_attesto_config(%__MODULE__{} = config, extra \\ []) do
    if extra == [] and request_config() === config do
      cached_request_protocol_config(config)
    else
      build_attesto_config(config, extra)
    end
  end

  defp cached_request_protocol_config(config) do
    case Process.get(@request_protocol_config_process_key) do
      {^config, %Attesto.Config{} = protocol_config} ->
        protocol_config

      _other ->
        protocol_config = build_attesto_config(config, [])
        Process.put(@request_protocol_config_process_key, {config, protocol_config})
        protocol_config
    end
  end

  defp build_attesto_config(config, extra) do
    # The resolved token path is passed automatically so the core builder's
    # `token_endpoint` (and the DPoP `htu` it derives) reflect where the host
    # mounted the endpoint, without the consumer hand-passing
    # `token_endpoint_path`. `extra` still wins (it is merged last) so a host
    # can override it explicitly if it must.
    [
      issuer: config.issuer,
      audience: config.audience,
      keystore: config.keystore,
      access_token_keystore: config.access_token_keystore,
      post_quantum_signatures: config.post_quantum_signatures,
      default_lifetime_seconds: config.access_token_ttl,
      token_endpoint_path: token_path(config)
    ]
    |> Keyword.merge(resolved_principal_kinds(config))
    |> Keyword.merge(extra)
    |> Attesto.Config.new()
  end

  # Resolve the host's `:principal_kinds` (a list or a callback returning one)
  # so to_attesto_config/1 yields a complete Attesto.Config for callers that do
  # not pass principal_kinds explicitly (e.g. the authorization endpoint
  # signing JARM responses). An explicit `extra` still wins. Omitted when
  # unresolved so Attesto.Config.new/1 surfaces the missing required value.
  defp resolved_principal_kinds(%__MODULE__{principal_kinds: principal_kinds} = config) do
    # Read the field directly: it is declared `[PrincipalKind.t()] | callback() |
    # nil`, so the list branch is reachable. (`config_callback/2` narrows its
    # return to `callback() | nil`, under which the `is_list` guard cannot hold.)
    case principal_kinds do
      kinds when is_list(kinds) and kinds != [] ->
        [principal_kinds: kinds]

      nil ->
        resolve_principal_kinds_from_store(config)

      callback ->
        case Callback.invoke(callback, []) do
          kinds when is_list(kinds) and kinds != [] -> [principal_kinds: kinds]
          _ -> []
        end
    end
  end

  defp resolve_principal_kinds_from_store(%__MODULE__{principal_store: module})
       when is_atom(module) and not is_nil(module) do
    if callback_exported?(module, :principal_kinds, 0) do
      case Callback.invoke({module, :principal_kinds}, []) do
        kinds when is_list(kinds) and kinds != [] -> [principal_kinds: kinds]
        _ -> []
      end
    else
      []
    end
  end

  defp resolve_principal_kinds_from_store(%__MODULE__{}), do: []

  # The default OAuth endpoint tails appended to the resolved
  # `:oauth_path_prefix` when no explicit per-endpoint override is set. These
  # reproduce the historic `/oauth/*` surface when the prefix is its default
  # `"/oauth"`.
  @authorize_tail "/authorize"
  @token_tail "/token"
  @par_tail "/par"
  @revocation_tail "/revoke"
  @introspection_tail "/introspect"
  @registration_tail "/register"
  @userinfo_tail "/userinfo"
  @device_authorization_tail "/device_authorization"
  @device_verification_tail "/device_verification"
  @backchannel_authentication_tail "/bc-authorize"
  @end_session_tail "/end_session"
  @check_session_tail "/check_session"
  @credential_tail "/credential"
  @nonce_tail "/nonce"
  @status_list_tail "/statuslist"
  @presentation_request_tail "/presentation_request"
  @presentation_response_tail "/presentation_response"
  @credential_offer_tail "/credential_offer"
  @deferred_credential_tail "/deferred_credential"

  @doc false
  @spec authorize_tail() :: String.t()
  def authorize_tail, do: @authorize_tail

  @doc false
  @spec credential_tail() :: String.t()
  def credential_tail, do: @credential_tail

  @doc false
  @spec nonce_tail() :: String.t()
  def nonce_tail, do: @nonce_tail

  @doc false
  @spec status_list_tail() :: String.t()
  def status_list_tail, do: @status_list_tail

  @doc false
  @spec presentation_request_tail() :: String.t()
  def presentation_request_tail, do: @presentation_request_tail

  @doc false
  @spec presentation_response_tail() :: String.t()
  def presentation_response_tail, do: @presentation_response_tail

  @doc false
  @spec credential_offer_tail() :: String.t()
  def credential_offer_tail, do: @credential_offer_tail

  @doc false
  @spec deferred_credential_tail() :: String.t()
  def deferred_credential_tail, do: @deferred_credential_tail

  @doc "The resolved request path of the OID4VCI credential endpoint."
  @spec credential_path(t()) :: String.t()
  def credential_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @credential_tail)

  @doc "The resolved request path of the OID4VCI nonce endpoint."
  @spec nonce_path(t()) :: String.t()
  def nonce_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @nonce_tail)

  @doc "The resolved request path of the Token Status List endpoint."
  @spec status_list_path(t()) :: String.t()
  def status_list_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @status_list_tail)

  @doc "The resolved request path of the OID4VCI credential-offer endpoint."
  @spec credential_offer_path(t()) :: String.t()
  def credential_offer_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @credential_offer_tail)

  @doc "The resolved request path of the OID4VCI deferred-credential endpoint."
  @spec deferred_credential_path(t()) :: String.t()
  def deferred_credential_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @deferred_credential_tail)

  @doc "Absolute URL of the OID4VCI credential endpoint."
  @spec credential_endpoint_url(t()) :: String.t()
  def credential_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, credential_path(config))

  @doc "Absolute URL of the OID4VCI nonce endpoint."
  @spec nonce_endpoint_url(t()) :: String.t()
  def nonce_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, nonce_path(config))

  @doc "Absolute URL of the Token Status List endpoint."
  @spec status_list_endpoint_url(t()) :: String.t()
  def status_list_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, status_list_path(config))

  @doc "Absolute URL of the OID4VCI deferred-credential endpoint."
  @spec deferred_credential_endpoint_url(t()) :: String.t()
  def deferred_credential_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, deferred_credential_path(config))

  @doc "The resolved request path of the OID4VP request-object endpoint."
  @spec presentation_request_path(t()) :: String.t()
  def presentation_request_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @presentation_request_tail)

  @doc "The resolved request path of the OID4VP direct-post response endpoint."
  @spec presentation_response_path(t()) :: String.t()
  def presentation_response_path(%__MODULE__{} = config), do: Endpoints.path(config, nil, @presentation_response_tail)

  @doc "Absolute URL of the OID4VP request-object endpoint."
  @spec presentation_request_endpoint_url(t()) :: String.t()
  def presentation_request_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, presentation_request_path(config))

  @doc "Absolute URL of the OID4VP direct-post response endpoint."
  @spec presentation_response_endpoint_url(t()) :: String.t()
  def presentation_response_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, presentation_response_path(config))

  @doc false
  @spec device_authorization_tail() :: String.t()
  def device_authorization_tail, do: @device_authorization_tail

  @doc false
  @spec device_verification_tail() :: String.t()
  def device_verification_tail, do: @device_verification_tail

  @doc "The resolved request path of the device-authorization endpoint (RFC 8628)."
  @spec device_authorization_path(t()) :: String.t()
  def device_authorization_path(%__MODULE__{device_authorization_path: override} = config),
    do: Endpoints.path(config, override, @device_authorization_tail)

  @doc "The resolved request path of the device-verification page (RFC 8628 §3.3)."
  @spec device_verification_path(t()) :: String.t()
  def device_verification_path(%__MODULE__{device_verification_path: override} = config),
    do: Endpoints.path(config, override, @device_verification_tail)

  @doc "Absolute URL of the device-authorization endpoint (advertised as `device_authorization_endpoint`, RFC 8628 §4)."
  @spec device_authorization_endpoint_url(t()) :: String.t()
  def device_authorization_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, device_authorization_path(config))

  @doc "Absolute URL of the device-verification page."
  @spec device_verification_endpoint_url(t()) :: String.t()
  def device_verification_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, device_verification_path(config))

  @doc false
  @spec backchannel_authentication_tail() :: String.t()
  def backchannel_authentication_tail, do: @backchannel_authentication_tail

  @doc "The resolved request path of the CIBA backchannel authentication endpoint (CIBA Core §7)."
  @spec backchannel_authentication_path(t()) :: String.t()
  def backchannel_authentication_path(%__MODULE__{backchannel_authentication_path: override} = config),
    do: Endpoints.path(config, override, @backchannel_authentication_tail)

  @doc "Absolute URL of the CIBA backchannel authentication endpoint (advertised as `backchannel_authentication_endpoint`, CIBA Core §4)."
  @spec backchannel_authentication_endpoint_url(t()) :: String.t()
  def backchannel_authentication_endpoint_url(%__MODULE__{} = config),
    do: Endpoints.url(config, backchannel_authentication_path(config))

  @doc false
  @spec end_session_tail() :: String.t()
  def end_session_tail, do: @end_session_tail

  @doc "The resolved request path of the end-session endpoint (RP-Initiated Logout 1.0)."
  @spec end_session_path(t()) :: String.t()
  def end_session_path(%__MODULE__{end_session_path: override} = config),
    do: Endpoints.path(config, override, @end_session_tail)

  @doc "Absolute URL of the end-session endpoint (advertised as `end_session_endpoint`, RP-Initiated Logout 1.0 §2)."
  @spec end_session_endpoint_url(t()) :: String.t()
  def end_session_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, end_session_path(config))

  @doc false
  @spec check_session_tail() :: String.t()
  def check_session_tail, do: @check_session_tail

  @doc "The resolved request path of the check-session iframe (Session Management 1.0 §3.3)."
  @spec check_session_path(t()) :: String.t()
  def check_session_path(%__MODULE__{check_session_path: override} = config),
    do: Endpoints.path(config, override, @check_session_tail)

  @doc "Absolute URL of the check-session iframe (advertised as `check_session_iframe`, Session Management 1.0 §3.3)."
  @spec check_session_iframe_url(t()) :: String.t()
  def check_session_iframe_url(%__MODULE__{} = config), do: Endpoints.url(config, check_session_path(config))

  @doc false
  @spec token_tail() :: String.t()
  def token_tail, do: @token_tail

  @doc false
  @spec par_tail() :: String.t()
  def par_tail, do: @par_tail

  @doc false
  @spec revocation_tail() :: String.t()
  def revocation_tail, do: @revocation_tail

  @doc false
  @spec introspection_tail() :: String.t()
  def introspection_tail, do: @introspection_tail

  @doc false
  @spec registration_tail() :: String.t()
  def registration_tail, do: @registration_tail

  @doc false
  @spec userinfo_tail() :: String.t()
  def userinfo_tail, do: @userinfo_tail

  @doc """
  The resolved request path of the authorization endpoint: the explicit
  `:authorize_path` override when set, otherwise `:oauth_path_prefix` joined
  with the conventional `#{@authorize_tail}` tail.
  """
  @spec authorize_path(t()) :: String.t()
  def authorize_path(%__MODULE__{authorize_path: override} = config),
    do: Endpoints.path(config, override, @authorize_tail)

  @doc """
  The resolved request path of the token endpoint. See `authorize_path/1`.
  """
  @spec token_path(t()) :: String.t()
  def token_path(%__MODULE__{token_path: override} = config), do: Endpoints.path(config, override, @token_tail)

  @doc """
  The resolved request path of the pushed-authorization-request endpoint
  (RFC 9126). See `authorize_path/1`.
  """
  @spec par_path(t()) :: String.t()
  def par_path(%__MODULE__{par_path: override} = config), do: Endpoints.path(config, override, @par_tail)

  @doc """
  The resolved request path of the revocation endpoint (RFC 7009). See
  `authorize_path/1`.
  """
  @spec revocation_path(t()) :: String.t()
  def revocation_path(%__MODULE__{revocation_path: override} = config),
    do: Endpoints.path(config, override, @revocation_tail)

  @doc """
  The resolved request path of the token introspection endpoint (RFC 7662). See
  `authorize_path/1`.
  """
  @spec introspection_path(t()) :: String.t()
  def introspection_path(%__MODULE__{introspection_path: override} = config),
    do: Endpoints.path(config, override, @introspection_tail)

  @doc """
  The resolved request path of the dynamic client registration endpoint
  (RFC 7591). See `authorize_path/1`.
  """
  @spec registration_path(t()) :: String.t()
  def registration_path(%__MODULE__{registration_path: override} = config),
    do: Endpoints.path(config, override, @registration_tail)

  @doc """
  The resolved request path of the UserInfo endpoint (OpenID Connect Core
  §5.3). See `authorize_path/1`.
  """
  @spec userinfo_path(t()) :: String.t()
  def userinfo_path(%__MODULE__{userinfo_path: override} = config), do: Endpoints.path(config, override, @userinfo_tail)

  # An explicit per-endpoint override wins over the prefix; otherwise the
  # endpoint path is the prefix joined with the conventional tail. The prefix
  # default `"/oauth"` reproduces the historic surface.
  @doc """
  Absolute URL of the authorization endpoint: the issuer merged with
  `authorize_path/1`. Advertised in the OpenID Provider Metadata when the host
  does not supply a separate `:authorization_endpoint`.
  """
  @spec authorize_endpoint_url(t()) :: String.t()
  def authorize_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, authorize_path(config))

  @doc """
  Absolute URL of the token endpoint: the issuer merged with `token_path/1`.
  Advertised as `token_endpoint` (RFC 8414 §2).
  """
  @spec token_endpoint_url(t()) :: String.t()
  def token_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, token_path(config))

  @doc """
  The `aud` values a `private_key_jwt` client assertion may carry (RFC 7523 §3).

  Defaults to `[config.issuer]`, which is the only RFC 10070-conforming value.
  Endpoint URLs are accepted only when the host lists them in
  `:client_assertion_audiences`. That mode does not conform to RFC 10070 and
  enables the audience-injection attack described in the moduledoc; it exists
  for clients that follow CIBA Core §7.1.
  """
  @spec client_assertion_audiences(t()) :: [String.t()]
  def client_assertion_audiences(%__MODULE__{} = config) do
    audiences =
      case config.client_assertion_audiences do
        nil -> [config.issuer]
        fun when is_function(fun, 1) -> fun.(config)
        audiences when is_list(audiences) -> audiences
      end

    validate_assertion_audience_list!(audiences, config, ":client_assertion_audiences callback")
  end

  @doc """
  Trusted Wallet Provider keys for attestation-based client authentication.

  Returns an RFC 7517 JWK Set, a single public JWK map, a list of public JWK
  maps, or `nil` when `attest_jwt_client_auth` is disabled.
  """
  @spec trusted_wallet_provider_jwks(t()) :: map() | [map()] | nil
  def trusted_wallet_provider_jwks(%__MODULE__{trusted_wallet_provider_jwks: jwks}), do: jwks

  @doc """
  Trusted keys for verifying a `key_attestation` header in a credential proof.

  Returns an RFC 7517 JWK Set, a single public JWK map, a list of public JWK
  maps, or `nil` when key-attestation verification is disabled.
  """
  @spec key_attestation_trusted_jwks(t()) :: map() | [map()] | nil
  def key_attestation_trusted_jwks(%__MODULE__{key_attestation_trusted_jwks: jwks}), do: jwks

  @doc """
  Whether a credential proof MUST carry a verified `key_attestation` header.
  """
  @spec require_key_attestation?(t()) :: boolean()
  def require_key_attestation?(%__MODULE__{require_key_attestation: true}), do: true
  def require_key_attestation?(%__MODULE__{}), do: false

  @doc """
  Absolute URL of the pushed-authorization-request endpoint: the issuer merged
  with `par_path/1`. Advertised as `pushed_authorization_request_endpoint`
  (RFC 9126 §5).
  """
  @spec par_endpoint_url(t()) :: String.t()
  def par_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, par_path(config))

  @doc """
  Absolute URL of the revocation endpoint: the issuer merged with
  `revocation_path/1`. Advertised as `revocation_endpoint` (RFC 8414 §2,
  RFC 7009).
  """
  @spec revocation_endpoint_url(t()) :: String.t()
  def revocation_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, revocation_path(config))

  @doc """
  Absolute URL of the token introspection endpoint (RFC 7662): the issuer merged
  with `introspection_path/1`. Advertised as `introspection_endpoint`.
  """
  @spec introspection_endpoint_url(t()) :: String.t()
  def introspection_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, introspection_path(config))

  # Every grant type the token endpoint implements: RFC 6749 authorization_code /
  # refresh_token / client_credentials and RFC 8693 token-exchange. This is the
  # default advertised + accepted set; `:grant_types_supported` is an exact
  # override, including when optional feature grants are enabled.
  @default_grant_types_supported [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange"
  ]

  @doc """
  The grant types the authorization server supports.

  Advertised as `grant_types_supported` (RFC 8414 §2) by both discovery documents
  and enforced by the token endpoint — a `grant_type` outside this set is rejected
  as `unsupported_grant_type` before dispatch. When unset, defaults to every
  grant the token endpoint implements (#{inspect(@default_grant_types_supported)})
  plus enabled optional-feature grants. When set, the list is exact, including
  `[]`; include the exact optional-feature URN yourself when the feature is
  enabled. This same catalog drives discovery, endpoint enforcement, and
  dynamic registration.
  """
  @grant_device_code "urn:ietf:params:oauth:grant-type:device_code"
  @grant_pre_authorized_code "urn:ietf:params:oauth:grant-type:pre-authorized_code"
  @grant_ciba "urn:openid:params:grant-type:ciba"

  @default_token_endpoint_auth_methods_supported [
    "client_secret_basic",
    "client_secret_post",
    "private_key_jwt",
    "none"
  ]
  @supported_token_endpoint_auth_methods @default_token_endpoint_auth_methods_supported ++
                                           [
                                             "attest_jwt_client_auth",
                                             "attest_jwt_client_auth_dpop",
                                             "tls_client_auth",
                                             "self_signed_tls_client_auth"
                                           ]
  @wallet_attestation_auth_method "attest_jwt_client_auth"

  @spec grant_types_supported(t()) :: [String.t()]
  # A non-nil list is an explicit operator policy, including `[]`; feature
  # switches must not widen it after validation. Only the nil/default branch
  # derives optional grants from enabled features.
  def grant_types_supported(%__MODULE__{grant_types_supported: list} = _config) when is_list(list), do: list

  def grant_types_supported(%__MODULE__{grant_types_supported: nil} = config),
    do:
      @default_grant_types_supported
      |> maybe_add_jwt_bearer(config)
      |> maybe_add_device_code(config)
      |> maybe_add_pre_authorized_code(config)
      |> maybe_add_ciba(config)

  def grant_types_supported(%__MODULE__{}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :grant_types_supported must be nil or a list of non-empty strings"
  end

  @doc """
  The client-authentication methods accepted at the token, PAR, and revocation
  endpoints. Endpoint-specific policies may narrow this catalog.

  This is the single catalog used by endpoint enforcement, discovery, and
  dynamic registration. Revocation advertises this effective catalog through
  `revocation_endpoint_auth_methods_supported`. When no explicit catalog is configured, wallet
  attestation is added only when trusted Wallet Provider keys are available.
  An explicitly configured catalog is never widened. The wallet-attestation
  method is omitted whenever its trusted verification keys are absent, including
  from an explicit list.
  """
  @spec token_endpoint_auth_methods_supported(t()) :: [String.t()]
  def token_endpoint_auth_methods_supported(%__MODULE__{token_endpoint_auth_methods_supported: methods} = config)
      when is_list(methods), do: maybe_enable_wallet_attestation(methods, config, false)

  def token_endpoint_auth_methods_supported(%__MODULE__{token_endpoint_auth_methods_supported: nil} = config),
    do: maybe_enable_wallet_attestation(@default_token_endpoint_auth_methods_supported, config, true)

  def token_endpoint_auth_methods_supported(%__MODULE__{}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :token_endpoint_auth_methods_supported must be nil or a list of non-empty strings"
  end

  defp maybe_enable_wallet_attestation(methods, config, add_when_configured?) do
    methods = Enum.reject(methods, &(&1 == "attest_jwt_client_auth_dpop"))

    case trusted_wallet_provider_jwks(config) do
      nil -> Enum.reject(methods, &(&1 == @wallet_attestation_auth_method))
      _jwks when add_when_configured? -> methods ++ [@wallet_attestation_auth_method]
      _jwks -> methods
    end
  end

  defp maybe_add_jwt_bearer(list, %__MODULE__{} = config) do
    if jwt_bearer_enabled?(config) and @grant_jwt_bearer not in list,
      do: list ++ [@grant_jwt_bearer],
      else: list
  end

  defp maybe_add_device_code(list, %__MODULE__{} = config) do
    if device_authorization_enabled?(config) and @grant_device_code not in list,
      do: list ++ [@grant_device_code],
      else: list
  end

  defp maybe_add_pre_authorized_code(list, %__MODULE__{} = config) do
    if pre_authorized_code_store(config) != nil and @grant_pre_authorized_code not in list,
      do: list ++ [@grant_pre_authorized_code],
      else: list
  end

  defp maybe_add_ciba(list, %__MODULE__{} = config) do
    if ciba_enabled?(config) and @grant_ciba not in list,
      do: list ++ [@grant_ciba],
      else: list
  end

  @doc """
  Absolute URL of the dynamic client registration endpoint: the issuer merged
  with `registration_path/1`. Advertised as `registration_endpoint` (RFC 7591
  §3) only when registration is enabled.
  """
  @spec registration_endpoint_url(t()) :: String.t()
  def registration_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, registration_path(config))

  @doc """
  Absolute URL of the UserInfo endpoint: the issuer merged with
  `userinfo_path/1`. This is the URL selected by
  `userinfo_endpoint: :derived`; an explicit URL or `nil` remains
  authoritative in Provider Metadata.
  """
  @spec userinfo_endpoint_url(t()) :: String.t()
  def userinfo_endpoint_url(%__MODULE__{} = config), do: Endpoints.url(config, userinfo_path(config))

  @doc """
  Absolute URL of an individual registered client's RFC 7592 management
  endpoint: the registration endpoint URL with the URL-encoded `client_id`
  appended. Returned as `registration_client_uri` in the RFC 7591 §3.2.1
  client information response.
  """
  @spec registration_client_uri(t(), String.t()) :: String.t()
  def registration_client_uri(%__MODULE__{} = config, client_id) when is_binary(client_id) do
    encoded = URI.encode(client_id, &URI.char_unreserved?/1)
    Endpoints.url(config, Endpoints.join_path(registration_path(config), encoded))
  end

  @doc """
  Selects the RFC 9728 protected-resource metadata URL for `conn`.

  A configured `:resource_metadata_resolver` is authoritative and may return
  an absolute HTTPS URL or `nil` to omit the `resource_metadata` auth-param for
  this request. Without a resolver, the static `:resource_metadata` value is
  returned unchanged. Invalid resolver results are omitted so a challenge
  never advertises an unusable or unsafe metadata URI. The resolver runs once
  per protected-resource request, including requests that authenticate
  successfully, because the selected URI must be in place before verification
  renders any challenge. Resolver exceptions are deliberately not rescued:
  trusted configuration that raises aborts the request - successful ones
  included - instead of disguising a host failure as an authentication
  response.

  The optional third argument is a plug option list. When it contains
  `:resource_metadata`, that explicit value (including `nil`) is authoritative,
  is validated by the same rules, and the configured resolver is not invoked.
  This keeps a per-plug override consistent across every error path.
  """
  @spec resource_metadata_url(t(), Plug.Conn.t()) :: String.t() | nil
  @spec resource_metadata_url(t(), Plug.Conn.t(), keyword()) :: String.t() | nil
  def resource_metadata_url(config, conn, plug_opts \\ [])

  def resource_metadata_url(%__MODULE__{} = config, %Plug.Conn{} = conn, plug_opts) when is_list(plug_opts) do
    candidate =
      case Keyword.fetch(plug_opts, :resource_metadata) do
        {:ok, explicit} ->
          explicit

        :error ->
          case config.resource_metadata_resolver do
            nil -> config.resource_metadata
            callback -> Callback.invoke(callback, [conn])
          end
      end

    if absolute_resource_url?(candidate), do: candidate
  end

  @doc false
  @spec valid_resource_metadata_url?(term()) :: boolean()
  def valid_resource_metadata_url?(candidate), do: absolute_resource_url?(candidate)

  @doc """
  Absolute URL of the JWK Set document (RFC 7517 §5; the `jwks_uri` per
  RFC 8414 §2). This library keeps the JWKS document outside
  `:oauth_path_prefix`, but preserves a tenant path carried by `:issuer`.
  """
  @spec jwks_uri(t()) :: String.t()
  def jwks_uri(%__MODULE__{} = config), do: Endpoints.url(config, "/.well-known/jwks.json")

  # ── Behaviour-module callback resolution ─────────────────────────────────

  # The resolution table. Each flat callback key maps to the behaviour-module
  # Config key that owns it and the `{function, arity}` that module must export
  # for the `{module, function}` form to win. The precedence is fixed: an
  # explicit flat key wins; else the installed behaviour module if it exports
  # the callback; else `nil`. The arity is the behaviour callback's arity, used
  # only for the `function_exported?` conformance check - the resolved value is
  # the bare `{module, function}` pair, invoked by the caller through
  # `AttestoPhoenix.Callback.invoke/2,3` (which appends the per-call args).
  #
  # `:registration` carries the optional management callbacks too, so a host
  # that installs a single registration module gets RFC 7592 management for
  # free; the required `register_client/1` stays a flat-only required key.
  @resolution %{
    load_client: {:client_store, :load_client, 1},
    verify_client_secret: {:client_store, :verify_client_secret, 2},
    verify_dummy_client_secret: {:client_store, :verify_dummy_client_secret, 1},
    client_auth_method: {:client_store, :client_auth_method, 1},
    client_id: {:client_store, :client_id, 1},
    client_jwks: {:client_store, :client_jwks, 1},
    client_mtls_metadata: {:client_store, :client_mtls_metadata, 1},
    client_redirect_uris: {:client_store, :client_redirect_uris, 1},
    client_post_logout_redirect_uris: {:client_store, :client_post_logout_redirect_uris, 1},
    client_backchannel_logout_uri: {:client_store, :client_backchannel_logout_uri, 1},
    client_backchannel_logout_session_required: {:client_store, :client_backchannel_logout_session_required, 1},
    client_frontchannel_logout_uri: {:client_store, :client_frontchannel_logout_uri, 1},
    client_frontchannel_logout_session_required: {:client_store, :client_frontchannel_logout_session_required, 1},
    client_public?: {:client_store, :client_public?, 1},
    client_native?: {:client_store, :client_native?, 1},
    client_requires_mtls?: {:client_store, :client_requires_mtls?, 1},
    client_requires_dpop?: {:client_store, :client_requires_dpop?, 1},
    client_subject_type: {:client_store, :client_subject_type, 1},
    client_userinfo_signed_response_alg: {:client_store, :client_userinfo_signed_response_alg, 1},
    client_grant_types: {:client_store, :client_grant_types, 1},
    client_ciba_registration: {:client_store, :client_ciba_registration, 1},
    load_principal: {:principal_store, :load_principal, 1},
    build_principal: {:principal_store, :build_principal, 3},
    build_refresh_principal: {:principal_store, :build_refresh_principal, 2},
    resolve_jwt_bearer_subject: {:principal_store, :resolve_jwt_bearer_subject, 1},
    authenticate_resource_owner: {:consent_policy, :authenticate_resource_owner, 3},
    consent: {:consent_policy, :consent, 3},
    authorize_scope: {:scope_policy, :authorize_scope, 2},
    authorize_subject_scope: {:scope_policy, :authorize_subject_scope, 4},
    on_event: {:event_sink, :on_event, 1},
    register_client: {:registration, :register_client, 1},
    unregister_client: {:registration, :unregister_client, 1},
    client_registration_access_token_hash: {:registration, :client_registration_access_token_hash, 1},
    client_registration_metadata: {:registration, :client_registration_metadata, 1},
    update_client: {:registration, :update_client, 2},
    build_userinfo_claims: {:claims_provider, :build_userinfo_claims, 3},
    build_id_token_claims: {:claims_provider, :build_id_token_claims, 4}
  }

  # Flat callbacks that are not provided by one of the behaviour-module
  # resolution entries above. The value is the number of request arguments
  # passed to `Callback.invoke/2`; a `{module, function, extra_args}` callback
  # must export this arity plus the number of extra arguments.
  @flat_callback_arities %{
    send_error: 3,
    no_store: 1,
    www_authenticate: 2,
    resource_metadata_resolver: 1,
    htu: 1,
    cert_der: 1,
    forwarded_cert_der: 1,
    client_certificate_chain_validated?: 2,
    verifier_certificate_trust: 1,
    verifier_status_resolver: 2,
    introspection_authorize: 2,
    build_credential: 3,
    build_deferred_credential: 2,
    authenticate_device_user: 1,
    render_device_verification: 2,
    authenticate_ciba_user: 1,
    notify_ciba_user: 3,
    issue_refresh_token?: 2,
    authorization_code_private_context: 1,
    authorization_code_completion: 2,
    authorization_code_issuance: 2,
    refresh_completion: 2,
    replay_check: 2,
    terminate_session: 2,
    render_logged_out: 2,
    render_authorization_error: 2,
    render_end_session_error: 2,
    interaction_browser_binding: 1
  }

  @max_callback_arity 255

  defp callback_contract(callback, arity) when is_function(callback) do
    if is_function(callback, arity), do: :ok, else: :wrong_arity
  end

  defp callback_contract({module, fun}, arity) when is_atom(module) and is_atom(fun) do
    callback_mfa_contract(module, fun, arity)
  end

  defp callback_contract({module, fun, extra}, arity) when is_atom(module) and is_atom(fun) and is_list(extra) do
    case callback_extra_arity(extra, arity) do
      {:ok, effective_arity} -> callback_mfa_contract(module, fun, effective_arity)
      :too_many -> :wrong_arity
    end
  end

  defp callback_contract(_callback, _arity), do: :invalid

  defp callback_mfa_contract(module, fun, arity) do
    case Code.ensure_loaded(module) do
      {:module, ^module} ->
        if function_exported?(module, fun, arity), do: :ok, else: :wrong_arity

      {:error, _reason} ->
        :unloadable
    end
  end

  # Do not walk an arbitrarily large host-provided extra-argument list. Erlang
  # function arities are capped at 255, so anything beyond the effective limit
  # is invalid regardless of how many elements follow it.
  defp callback_extra_arity(extra, call_arity) do
    max_extra = @max_callback_arity - call_arity

    Enum.reduce_while(extra, 0, fn _arg, count ->
      if count < max_extra do
        {:cont, count + 1}
      else
        {:halt, :too_many}
      end
    end)
    |> case do
      :too_many -> :too_many
      extra_count -> {:ok, call_arity + extra_count}
    end
  end

  defp callback_label(key) when is_atom(key), do: inspect(key)
  defp callback_label(label) when is_binary(label), do: label

  defp callback_arity_description(0), do: "zero-argument"
  defp callback_arity_description(1), do: "one-argument"
  defp callback_arity_description(2), do: "two-argument"
  defp callback_arity_description(3), do: "three-argument"
  defp callback_arity_description(4), do: "four-argument"
  defp callback_arity_description(arity), do: "#{arity}-argument"

  defp validate_configured_callback!(_key, nil, _arity), do: :ok

  defp validate_configured_callback!(key, callback, arity) do
    case callback_contract(callback, arity) do
      :ok ->
        :ok

      :unloadable ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{callback_label(key)} must be a " <>
                "#{callback_arity_description(arity)} callback in a supported form; " <>
                "#{callback_label(key)} callback module cannot be loaded."

      _invalid ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{callback_label(key)} must be a " <>
                "#{callback_arity_description(arity)} callback in a supported form."
    end
  end

  defp validate_flat_callbacks!(%__MODULE__{} = config) do
    Enum.each(@resolution, fn {key, {_store_key, _fun, arity}} ->
      callback = Map.get(config, key)

      # Accept the three-argument `:authorize_scope` form for the request's
      # resources and the two-argument `:resolve_jwt_bearer_subject` form for
      # issuer and recipient-tenant context.
      expanded_arity =
        key in [:authorize_scope, :resolve_jwt_bearer_subject] and
          callback_contract(callback, arity + 1) == :ok

      if !expanded_arity, do: validate_configured_callback!(key, callback, arity)
    end)

    Enum.each(@flat_callback_arities, fn {key, arity} ->
      validate_configured_callback!(key, Map.get(config, key), arity)
    end)

    # These two options intentionally have narrower contracts than the general
    # callback type: audiences may be a static list or a one-argument function,
    # while a list of principal kinds is also a valid static value.
    validate_client_assertion_audiences!(config.client_assertion_audiences, config)
    validate_cors_origins!(config.cors_origins)

    case config.principal_kinds do
      nil -> :ok
      kinds when is_list(kinds) -> :ok
      callback -> validate_configured_callback!(:principal_kinds, callback, 0)
    end

    resource_indicators = resource_indicators(config)

    validate_configured_callback!(
      ":resource_indicators :allowed_resources_for",
      Keyword.get(resource_indicators, :allowed_resources_for),
      1
    )

    validate_configured_callback!(
      ":resource_indicators :default_resources_for",
      Keyword.get(resource_indicators, :default_resources_for),
      2
    )

    jwt_bearer = jwt_bearer(config)

    validate_configured_callback!(
      ":jwt_bearer :jwks_resolver",
      Keyword.get(jwt_bearer, :jwks_resolver),
      2
    )

    validate_configured_callback!(
      ":jwt_bearer :resolve_trusted_issuer",
      Keyword.get(jwt_bearer, :resolve_trusted_issuer),
      3
    )
  end

  defp validate_client_assertion_audiences!(nil, _config), do: :ok

  defp validate_client_assertion_audiences!(audiences, config) when is_list(audiences) do
    _ = validate_assertion_audience_list!(audiences, config, ":client_assertion_audiences")
    :ok
  end

  defp validate_client_assertion_audiences!(callback, _config) when is_function(callback, 1), do: :ok

  defp validate_client_assertion_audiences!(_invalid, _config) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :client_assertion_audiences must be a non-empty list of " <>
            "distinct absolute URI strings from this server's issuer and token, PAR, or " <>
            "backchannel authentication endpoint URLs, or a one-argument function returning such a list."
  end

  defp validate_cors_origins!(policy) when policy in [:*, :all, "*", false], do: :ok

  defp validate_cors_origins!(origins) when is_list(origins) and origins != [] do
    if Enum.all?(origins, &valid_cors_origin?/1) and Enum.uniq(origins) == origins do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :cors_origins must be a non-empty list of distinct HTTP/HTTPS origins"
    end
  end

  defp validate_cors_origins!(callback) do
    case callback_contract(callback, 1) do
      :ok ->
        :ok

      _ ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :cors_origins must be :*, false, a non-empty list of origins, or a 1-arity callback"
    end
  end

  defp valid_cors_origin?(value) when is_binary(value) do
    uri = URI.parse(value)

    uri.scheme in ["http", "https"] and is_binary(uri.host) and uri.host != "" and
      is_nil(uri.userinfo) and uri.path in [nil, ""] and is_nil(uri.query) and is_nil(uri.fragment)
  end

  defp valid_cors_origin?(_), do: false

  defp permitted_client_assertion_audiences(%__MODULE__{} = config) do
    [
      config.issuer,
      token_endpoint_url(config),
      par_endpoint_url(config),
      backchannel_authentication_endpoint_url(config)
    ]
  end

  defp validate_assertion_audience_list!(audiences, config, source) when is_list(audiences) and audiences != [] do
    permitted = permitted_client_assertion_audiences(config)

    if Enum.all?(audiences, &(&1 in permitted)) and Enum.uniq(audiences) == audiences do
      audiences
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: #{source} must return a non-empty list of distinct, " <>
              "non-empty absolute URI strings chosen from #{inspect(permitted)}; got #{inspect(audiences)}."
    end
  end

  defp validate_assertion_audience_list!(audiences, config, source) do
    permitted = permitted_client_assertion_audiences(config)

    raise ArgumentError,
          "AttestoPhoenix.Config: #{source} must return a non-empty list of distinct, " <>
            "non-empty absolute URI strings chosen from #{inspect(permitted)}; got #{inspect(audiences)}."
  end

  # The behaviour-module Config keys, each paired with the behaviour module it
  # is expected to implement. Used for boot-time conformance validation.
  @behaviour_modules %{
    client_store: AttestoPhoenix.ClientStore,
    principal_store: AttestoPhoenix.PrincipalStore,
    consent_policy: AttestoPhoenix.ConsentPolicy,
    scope_policy: AttestoPhoenix.ScopePolicy,
    event_sink: AttestoPhoenix.EventSink,
    registration: AttestoPhoenix.RegistrationStore,
    claims_provider: AttestoPhoenix.ClaimsProvider
  }

  @doc """
  Resolve a configured callback by its flat `key`.

  Precedence (see the "Behaviour-module Config keys" section): the explicit
  flat key wins when set; otherwise the installed behaviour module wins when it
  exports the corresponding behaviour callback; otherwise `nil`. The result is a
  value an `AttestoPhoenix.Callback.invoke/2,3` caller can run (an anonymous
  function, a `{module, function}` pair, a `{module, function, extra_args}`
  triple), or `nil`.
  """
  @spec resolve_callback(t(), atom()) :: callback() | nil
  def resolve_callback(%__MODULE__{} = config, key) when is_atom(key) do
    case Map.get(config, key) do
      nil -> resolve_from_store(config, key)
      flat -> flat
    end
  end

  defp resolve_from_store(%__MODULE__{principal_store: module} = config, :resolve_jwt_bearer_subject)
       when is_atom(module) and not is_nil(module) do
    if callback_exported?(module, :resolve_jwt_bearer_subject, 2),
      do: {module, :resolve_jwt_bearer_subject},
      else: resolve_default_store_callback(config, :resolve_jwt_bearer_subject)
  end

  defp resolve_from_store(%__MODULE__{} = config, key), do: resolve_default_store_callback(config, key)

  defp resolve_default_store_callback(%__MODULE__{} = config, key) do
    with {store_key, fun, arity} <- Map.get(@resolution, key),
         module when is_atom(module) and not is_nil(module) <- Map.get(config, store_key),
         true <- callback_exported?(module, fun, arity) do
      {module, fun}
    else
      _ -> nil
    end
  end

  defp callback_exported?(module, fun, arity) do
    case Code.ensure_loaded(module) do
      {:module, ^module} -> function_exported?(module, fun, arity)
      {:error, _reason} -> false
    end
  end

  # One resolver fun per flat callback key except `:authorize_scope`, whose
  # public resolver supplies the documented catalog-based default below. Each
  # generated function is a thin alias over
  # `resolve_callback/2` so consumers read the callback by name without knowing
  # the resolution table, matching the integrator's "resolver funs on Config"
  # surface. They return the same `callback()`-or-`nil` value.
  for {key, _} <- Map.delete(@resolution, :authorize_scope) do
    name = key |> Atom.to_string() |> String.trim_trailing("?") |> Kernel.<>("_fun")
    name = String.to_atom(name)

    @doc """
    Resolve the `#{key}` callback. See `resolve_callback/2`.
    """
    @spec unquote(name)(t()) :: callback() | nil
    def unquote(name)(%__MODULE__{} = config), do: resolve_callback(config, unquote(key))
  end

  @doc """
  Resolve the host's scope-authorization callback, or return the built-in
  policy that accepts only scopes in the effective authorization-server
  catalog.

  An explicit `:authorize_scope` callback or installed `:scope_policy` module
  always takes precedence, so host client and user restrictions are preserved.
  """
  @spec authorize_scope_fun(t()) :: callback()
  def authorize_scope_fun(%__MODULE__{} = config) do
    case resolve_callback(config, :authorize_scope) do
      nil -> default_authorize_scope_fun(effective_scopes_supported(config))
      callback -> callback
    end
  end

  @doc """
  Whether the host supplies its own scope policy, as `:authorize_scope` or a
  `:scope_policy` module, rather than using the built-in catalog policy.
  """
  @spec host_scope_policy?(t()) :: boolean()
  def host_scope_policy?(%__MODULE__{} = config),
    do: not is_nil(config.authorize_scope) or not is_nil(config.scope_policy)

  @doc """
  The scope-authorization callback and the arity to call it with.

  The three-argument form `(client, requested_scope, resources)` is preferred:
  an explicit `:authorize_scope` function of arity 3 (or an MFA that resolves
  to one), or a `:scope_policy` module exporting `authorize_scope/3`. Otherwise
  the two-argument form is used, including the built-in catalog policy.
  """
  @spec authorize_scope_callback(t()) :: {callback(), 2 | 3}
  def authorize_scope_callback(%__MODULE__{authorize_scope: nil, scope_policy: module} = config)
      when is_atom(module) and not is_nil(module) do
    if callback_exported?(module, :authorize_scope, 3),
      do: {{module, :authorize_scope}, 3},
      else: {authorize_scope_fun(config), 2}
  end

  def authorize_scope_callback(%__MODULE__{authorize_scope: nil} = config), do: {authorize_scope_fun(config), 2}

  def authorize_scope_callback(%__MODULE__{authorize_scope: flat}) do
    {flat, if(callback_contract(flat, 3) == :ok, do: 3, else: 2)}
  end

  @doc false
  @spec resolve_jwt_bearer_subject_callback(t()) :: {callback() | nil, 1 | 2}
  def resolve_jwt_bearer_subject_callback(%__MODULE__{} = config) do
    callback = resolve_jwt_bearer_subject_fun(config)
    {callback, if(callback_contract(callback, 2) == :ok, do: 2, else: 1)}
  end

  defp default_authorize_scope_fun(scopes_supported) do
    catalog = MapSet.new(scopes_supported)

    fn _client, requested ->
      if is_list(requested) and Enum.all?(requested, &MapSet.member?(catalog, &1)) do
        {:ok, requested}
      else
        {:error, :invalid_scope}
      end
    end
  end

  @doc """
  Resolve and load the host's client by `client_id` (RFC 6749 §2.2).

  A required callback (`:load_client` / `AttestoPhoenix.ClientStore`); this
  helper invokes the resolved callback so consumers do not re-derive it.
  """
  @spec client_store_load(t(), String.t()) ::
          {:ok, term()} | {:error, :not_found | :revoked}
  def client_store_load(%__MODULE__{} = config, client_id) do
    case Callback.invoke(load_client_fun(config), [client_id]) do
      {:ok, _client} = found -> found
      {:error, reason} = absent when reason in [:not_found, :revoked] -> absent
      _invalid -> raise RuntimeError, ":load_client callback violated its return contract"
    end
  end

  @doc """
  Resolve the host identifier for an opaque client.

  A client resolved from a Client ID Metadata Document carries its validated
  URL identifier in the document. That identifier is returned directly; the
  host callback only receives host-owned client values.

  `absent_default` is used only when no `:client_id` callback is configured.
  Once configured, the callback must honor its non-empty-string contract;
  invalid results are integration faults and never fall through to a
  credential-carried identifier.
  """
  @spec client_identifier(t(), term(), term()) :: String.t() | term()
  def client_identifier(config, client, absent_default \\ nil)

  def client_identifier(%__MODULE__{}, %CIMDClient{metadata: metadata}, _absent_default) do
    ClientIdMetadata.client_id(metadata)
  end

  def client_identifier(%__MODULE__{} = config, client, absent_default) do
    case client_id_fun(config) do
      nil ->
        absent_default

      callback ->
        case Callback.invoke(callback, [client]) do
          client_id when is_binary(client_id) and client_id != "" ->
            client_id

          _invalid ->
            raise RuntimeError,
                  "AttestoPhoenix.Config :client_id callback violated its return contract"
        end
    end
  end

  @doc """
  Resolve and run the host's constant-time client-secret verification
  (RFC 6749 §2.3.1) for `client`/`presented_secret`.
  """
  @spec client_store_verify_secret(t(), term(), String.t()) :: boolean()
  def client_store_verify_secret(%__MODULE__{} = config, client, presented_secret),
    do:
      Callback.invoke_boolean(
        verify_client_secret_fun(config),
        [client, presented_secret],
        false,
        :verify_client_secret
      )

  @doc """
  Invokes the host's `:build_userinfo_claims` callback for the authenticated
  subject and returns the raw claims map it produces.

  The callback is applied with `[subject, granted_scopes, requested_claims]`
  (see the `:build_userinfo_claims` key documentation). It is the claim source
  for the UserInfo endpoint (OpenID Connect Core §5.3); the host owns the claim
  values, the controller owns the scope-to-claim shaping. Raises
  `ArgumentError` when the host has not configured the callback, so a mounted
  UserInfo endpoint cannot silently return an empty document.
  """
  @spec build_userinfo_claims(t(), String.t(), [String.t()], map()) :: map() | {:error, :invalid_token}
  def build_userinfo_claims(%__MODULE__{} = config, subject, scopes, requested) do
    case build_userinfo_claims_fun(config) do
      nil ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :build_userinfo_claims is required to serve the UserInfo endpoint"

      callback ->
        Callback.invoke(callback, [subject, scopes, requested])
    end
  end

  @typedoc "The host-provided values used to issue one SD-JWT VC."
  @type sd_jwt_credential_result :: %{
          required(:vct) => String.t(),
          required(:claims) => map(),
          optional(:issued_at) => integer(),
          optional(:valid_from) => integer(),
          optional(:valid_until) => integer()
        }

  @typedoc "The host-provided values used to issue one JWT VC."
  @type jwt_vc_credential_result :: %{
          required(:credential_type) => String.t(),
          required(:claims) => map(),
          optional(:valid_from) => integer(),
          optional(:valid_until) => integer()
        }

  @typedoc "The host-provided values used to issue one mdoc credential."
  @type mdoc_credential_result :: %{
          required(:namespaces) => %{String.t() => %{String.t() => term()}},
          required(:valid_until) => integer(),
          optional(:doc_type) => String.t(),
          optional(:issued_at) => integer(),
          optional(:valid_from) => integer()
        }

  @type credential_result ::
          sd_jwt_credential_result() | jwt_vc_credential_result() | mdoc_credential_result()

  @doc """
  Returns the configured authorization-code private-context callback, or `nil`.

  See the `:authorization_code_private_context` option. The value the callback
  returns rides with the code inside the canonical grant `:claims` and is
  surfaced only to `:authorization_code_completion`.
  """
  @spec authorization_code_private_context_fun(t()) :: callback() | nil
  def authorization_code_private_context_fun(%__MODULE__{} = config),
    do: Callback.config_callback(config, :authorization_code_private_context)

  @doc """
  Returns the configured authorization-code completion callback, or `nil`.

  See the `:authorization_code_completion` option. When `nil`, the token
  endpoint runs the completion continuation directly. The continuation closure
  captures completion state, including the plaintext authorization code;
  trusted host code MUST NOT inspect or dump its function environment.
  """
  @spec authorization_code_completion_fun(t()) :: callback() | nil
  def authorization_code_completion_fun(%__MODULE__{} = config),
    do: Callback.config_callback(config, :authorization_code_completion)

  @doc """
  The host's optional wrapper around authorization-code issuance.

  See the `:authorization_code_issuance` option. When `nil`, the authorization
  endpoint issues the code directly.
  """
  @spec authorization_code_issuance_fun(t()) :: callback() | nil
  def authorization_code_issuance_fun(%__MODULE__{} = config),
    do: Callback.config_callback(config, :authorization_code_issuance)

  @doc """
  The host's optional wrapper around the refresh grant's rotation and mint.

  See the `:refresh_completion` option. When `nil`, the token endpoint rotates
  and mints directly.
  """
  @spec refresh_completion_fun(t()) :: callback() | nil
  def refresh_completion_fun(%__MODULE__{} = config), do: Callback.config_callback(config, :refresh_completion)

  @doc "Returns the configured OID4VCI credential builder callback, or `nil`."
  @spec build_credential_fun(t()) :: callback() | nil
  def build_credential_fun(%__MODULE__{} = config), do: Callback.config_callback(config, :build_credential)

  @doc """
  Invokes the host's `:build_credential` callback for the authenticated subject,
  requested credential configuration, and holder public JWK.

  Raises `ArgumentError` when the callback is not configured, so a mounted
  Credential endpoint cannot silently issue an empty credential.
  """
  @spec build_credential(t(), String.t(), String.t(), map()) ::
          {:ok, credential_result()} | {:error, term()}
  def build_credential(%__MODULE__{} = config, subject, credential_configuration_id, holder_jwk) do
    case build_credential_fun(config) do
      nil ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :build_credential is required to serve the Credential endpoint"

      callback ->
        Callback.invoke(callback, [subject, credential_configuration_id, holder_jwk])
    end
  end

  @doc "Returns the configured OID4VCI deferred-credential builder callback, or `nil`."
  @spec build_deferred_credential_fun(t()) :: callback() | nil
  def build_deferred_credential_fun(%__MODULE__{} = config),
    do: Callback.config_callback(config, :build_deferred_credential)

  @doc """
  Invokes the host's `:build_deferred_credential` callback for the
  authenticated subject and the transaction id the wallet is polling.

  Raises `ArgumentError` when the callback is not configured, so a Deferred
  Credential endpoint request cannot silently issue an empty credential.
  """
  # Callback results are deliberately broad here: the host function is invoked
  # dynamically, so the controller must retain its runtime result-contract
  # check for malformed values even though the documented success form is a
  # `credential_result()` map.
  @spec build_deferred_credential(t(), String.t(), String.t()) ::
          term()
  def build_deferred_credential(%__MODULE__{} = config, subject, transaction_id) do
    case build_deferred_credential_fun(config) do
      nil ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :build_deferred_credential is required to serve the " <>
                "Deferred Credential endpoint"

      callback ->
        Callback.invoke(callback, [subject, transaction_id])
    end
  end

  # Logout must never fail open: an enabled end-session endpoint with no host
  # `:terminate_session` callback could report "logged out" without clearing the
  # session. Refuse to build such a config.
  defp validate_logout!(%__MODULE__{} = config) do
    validate_logout_retry_backoff!(config)

    case Keyword.get(config.logout, :enabled, false) do
      true ->
        validate_logout_store!(Map.get(config, :logout_session_store))
        validate_logout_retry_driver!(config)

        case config.terminate_session do
          nil ->
            raise ArgumentError,
                  "AttestoPhoenix.Config: :terminate_session is required when logout is enabled " <>
                    "(logout: [enabled: true]). Add a `terminate_session: &MyApp.AuthZ.terminate_session/2` " <>
                    "callback that clears the host's browser session — the library must not serve an " <>
                    "end-session endpoint that cannot actually log the user out. Or disable logout."

          _callback ->
            :ok
        end

      _disabled ->
        :ok
    end
  end

  defp validate_logout_retry_backoff!(%__MODULE__{} = config) do
    opts = logout(config)
    initial = Keyword.get(opts, :retry_initial_delay_seconds)
    maximum = Keyword.get(opts, :retry_max_delay_seconds)

    cond do
      not (is_integer(initial) and initial > 0) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: logout :retry_initial_delay_seconds must be a positive integer"

      not (is_integer(maximum) and maximum > 0 and maximum <= @max_logout_retry_delay_seconds) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: logout :retry_max_delay_seconds must be a positive integer " <>
                "not exceeding #{@max_logout_retry_delay_seconds}"

      initial > maximum ->
        raise ArgumentError,
              "AttestoPhoenix.Config: logout :retry_initial_delay_seconds must not exceed " <>
                ":retry_max_delay_seconds"

      true ->
        :ok
    end
  end

  defp validate_logout_store!(nil), do: :ok

  defp validate_logout_store!(store) when is_atom(store) do
    required = [record: 1, lease_targets: 4, acknowledge_targets: 2, release_targets: 2]

    case Code.ensure_loaded(store) do
      {:module, ^store} ->
        missing = Enum.reject(required, fn {function, arity} -> function_exported?(store, function, arity) end)

        if missing != [] do
          raise ArgumentError,
                "AttestoPhoenix.Config: :logout_session_store #{inspect(store)} must implement " <>
                  "Attesto.LogoutSessionStore's lease callbacks; missing #{inspect(missing)}"
        end

      _other ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :logout_session_store must be a loadable module implementing " <>
                "Attesto.LogoutSessionStore"
    end
  end

  defp validate_logout_store!(_store) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :logout_session_store must be a module implementing " <>
            "Attesto.LogoutSessionStore"
  end

  defp validate_logout_retry_driver!(%__MODULE__{
         logout_session_store: EctoLogoutSessionStore,
         sweep_interval_ms: interval
       })
       when is_integer(interval) and interval > 0, do: :ok

  defp validate_logout_retry_driver!(%__MODULE__{logout_session_store: EctoLogoutSessionStore}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: the bundled Ecto logout-session store requires a positive " <>
            ":sweep_interval_ms so released or expired delivery leases are retried automatically"
  end

  defp validate_logout_retry_driver!(%__MODULE__{}), do: :ok

  # CIBA is opt-in and cannot function without persistence for the mutable
  # authentication-request record and a way to resolve the request's hint to an
  # end-user (CIBA §7.1: the user MUST be identified before the auth_req_id is
  # issued). Fail closed at build time rather than serve a backchannel endpoint
  # that can only ever error.
  defp validate_ciba!(%__MODULE__{} = config) do
    if ciba_enabled?(config) do
      if :push in List.wrap(ciba_delivery_modes(config)) do
        raise ArgumentError,
              "AttestoPhoenix.Config: CIBA :push delivery is not implemented and cannot be " <>
                "advertised. Configure `ciba: [delivery_modes: [:poll, :ping]]` or disable CIBA."
      end

      if is_nil(ciba_store(config)) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :ciba_store is required when CIBA is enabled " <>
                "(ciba: [enabled: true]). Add a `ciba_store: MyApp.EctoCIBAStore` implementing " <>
                "Attesto.CIBAStore (or AttestoPhoenix.Store.EctoCIBAStore). Or disable CIBA."
      end

      if is_nil(config.authenticate_ciba_user) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :authenticate_ciba_user is required when CIBA is enabled " <>
                "(ciba: [enabled: true]). Add an `authenticate_ciba_user: &MyApp.AuthZ.authenticate_ciba_user/1` " <>
                "callback that resolves the request's login hint to a subject (and checks any user_code) — " <>
                "the library cannot identify the end-user a backchannel request names. Or disable CIBA."
      end

      if Keyword.get(ciba(config), :require_signed_request, false) == true and
           is_nil(config.replay_check) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :replay_check is required when CIBA signed authentication " <>
                "requests are required (ciba: [enabled: true, require_signed_request: true]). " <>
                "Configure `{AttestoPhoenix.Store.EctoReplayCheck, :check_and_record}` for a " <>
                "cluster-safe atomic replay boundary, or explicitly configure and supervise a " <>
                "single-node implementation."
      end
    end

    validate_ciba_login_hint_token_types!(config)
  end

  defp validate_ciba_login_hint_token_types!(config) do
    types = Keyword.get(ciba(config), :login_hint_token_types_supported, [])

    if not Attesto.CIBA.valid_login_hint_token_types?(types) do
      raise ArgumentError,
            "AttestoPhoenix.Config: ciba: [:login_hint_token_types_supported] must be a " <>
              "duplicate-free list of at most 64 non-empty control-free UTF-8 strings, " <>
              "each at most 128 bytes"
    end
  end

  # Without this callback an unknown client is refused faster than a wrong
  # secret, which tells a caller which client identifiers exist.
  defp validate_dummy_client_secret!(config) do
    methods = token_endpoint_auth_methods_supported(config)

    if Enum.any?(~w(client_secret_basic client_secret_post), &(&1 in methods)) and
         is_nil(verify_dummy_client_secret_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :verify_dummy_client_secret is required when " <>
              ":token_endpoint_auth_methods_supported includes client_secret_basic or " <>
              "client_secret_post. It must do the same password-hash work as " <>
              ":verify_client_secret, so that response time does not reveal which clients exist. " <>
              "Add a `verify_dummy_client_secret: &MyApp.AuthZ.verify_dummy_client_secret/1` " <>
              "callback, or implement it in the `:client_store` module."
    end
  end

  # Without a consent callback the authorization endpoint treats a confidential
  # client as trusted by the operator. A dynamic registrant chooses its own
  # authentication method, so that inference does not hold once registration is
  # open (RFC 6749 §10.2).
  defp validate_registration_consent!(%__MODULE__{registration_enabled: true} = config) do
    if "authorization_code" in grant_types_supported(config) and is_nil(consent_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :consent is required when :registration_enabled is true and " <>
              "authorization_code is supported. Without it, a client that registered itself with a " <>
              "secret would receive an authorization code with no approval from the user. Add a " <>
              "`consent: &MyApp.AuthZ.consent/3` callback (or install a `:consent_policy` module " <>
              "implementing AttestoPhoenix.ConsentPolicy) or set `registration_enabled: false`."
    end
  end

  defp validate_registration_consent!(%__MODULE__{}), do: :ok

  # A configured explicit default registration scope must be within the catalog
  # the server advertises — otherwise a scopeless DCR client would be assigned a
  # scope the server does not support. (`:scopes_supported` is a subset of itself
  # by construction.)
  defp validate_registration_default_scope!(%__MODULE__{registration_default_scope: list} = config)
       when is_list(list) do
    catalog = effective_scopes_supported(config)

    case Enum.reject(list, &(&1 in catalog)) do
      [] ->
        :ok

      unknown ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :registration_default_scope contains scope(s) " <>
                "#{inspect(unknown)} not in :scopes_supported. The default assigned to a " <>
                "scopeless dynamic registration must be a subset of the advertised catalog."
    end
  end

  defp validate_registration_default_scope!(%__MODULE__{}), do: :ok

  # The registration grant catalog must be a subset of the server's grant
  # catalog: a grant the token endpoint rejects cannot be registrable, and a
  # non-list value must not silently widen registration back to the full set.
  defp validate_registration_grant_types!(%__MODULE__{registration_grant_types: nil}), do: :ok

  defp validate_registration_grant_types!(%__MODULE__{registration_grant_types: list} = config) when is_list(list) do
    supported = grant_types_supported(config)
    unsupported = Enum.reject(list, &(&1 in supported))

    cond do
      not Enum.all?(list, &(is_binary(&1) and &1 != "")) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :registration_grant_types must be a list of non-empty grant type strings"

      Enum.uniq(list) != list ->
        raise ArgumentError, "AttestoPhoenix.Config: :registration_grant_types contains duplicate entries"

      unsupported != [] ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :registration_grant_types contains grant type(s) " <>
                "#{inspect(unsupported)} not in :grant_types_supported #{inspect(supported)}"

      true ->
        :ok
    end
  end

  defp validate_registration_grant_types!(%__MODULE__{}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :registration_grant_types must be nil or a list of grant type strings"
  end

  # Session Management must never fail open: with no OP secret the browser-state
  # value would be a bare random string an injected/parent-domain cookie could
  # forge (and a login-state change could not rotate). Refuse to build a config
  # that enables session management without a usable HMAC key. 32 bytes matches
  # the SHA-256 block/output security level the value's MAC targets.
  @min_browser_state_secret_bytes 32

  defp validate_session_management!(%__MODULE__{} = config) do
    if session_management_enabled?(config) do
      secret = browser_state_secret(config)

      if not (is_binary(secret) and byte_size(secret) >= @min_browser_state_secret_bytes) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :browser_state_secret is required when session management " <>
                "is enabled (session_management: [enabled: true]) and must be at least " <>
                "#{@min_browser_state_secret_bytes} bytes. It is the OP-only HMAC key that makes the " <>
                "OP browser-state cookie OP-owned (an injected/forged cookie cannot forge " <>
                "`unchanged`) and login-bound (a re-auth/account switch rotates it). Set " <>
                "`session_management: [enabled: true, browser_state_secret: <secret>]` with a value " <>
                "from e.g. `:crypto.strong_rand_bytes(32)` (or a Base64 string of it), or disable " <>
                "session management."
      end
    end

    :ok
  end

  # Check issuer configuration and the local subject resolver at startup so
  # incomplete configuration fails before redemption. A non-empty `:issuers`
  # map, `:resolve_trusted_issuer`, or `:jwks_resolver` satisfies the issuer
  # configuration check. At redemption, the server must establish issuer
  # trust before resolving keys (ID-JAG draft -06 §4.4.1).
  defp validate_jwt_bearer!(%__MODULE__{} = config) do
    if jwt_bearer_enabled?(config) do
      validate_jwt_bearer_options!(jwt_bearer(config))
      validate_jwt_bearer_issuers_algs!(Keyword.get(jwt_bearer(config), :issuers, %{}))

      if is_nil(resolve_jwt_bearer_subject_fun(config)) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :resolve_jwt_bearer_subject is required when the " <>
                "jwt_bearer grant is enabled. Configure a callback or implement it in the :principal_store."
      end
    end

    :ok
  end

  defp validate_jwt_bearer_options!(opts) do
    issuers = Keyword.get(opts, :issuers, %{})

    if (not is_map(issuers) or map_size(issuers) == 0) and
         is_nil(Keyword.get(opts, :resolve_trusted_issuer)) and is_nil(Keyword.get(opts, :jwks_resolver)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: jwt_bearer requires a non-empty :issuers map " <>
              "or a :resolve_trusted_issuer callback when :enabled is true."
    end

    if Keyword.get(opts, :public_clients) not in [:deny, :allow] do
      raise ArgumentError, "AttestoPhoenix.Config: jwt_bearer :public_clients must be :deny or :allow."
    end

    types = Keyword.fetch!(opts, :authorization_details_types_supported)

    if !(is_list(types) and Enum.all?(types, &(is_binary(&1) and &1 != ""))) do
      raise ArgumentError,
            "AttestoPhoenix.Config: jwt_bearer :authorization_details_types_supported must be a list of non-empty strings."
    end
  end

  defp validate_jwt_bearer_issuers_algs!(issuers) when is_map(issuers),
    do: Enum.each(issuers, &validate_jwt_bearer_issuer_algs!/1)

  defp validate_jwt_bearer_issuers_algs!(_issuers), do: :ok

  defp validate_jwt_bearer_issuer_algs!({issuer, issuer_opts}) when is_list(issuer_opts) or is_map(issuer_opts) do
    case if(is_map(issuer_opts),
           do: Map.fetch(issuer_opts, :allowed_algs),
           else: Keyword.fetch(issuer_opts, :allowed_algs)
         ) do
      :error ->
        :ok

      {:ok, algs} ->
        if !(is_list(algs) and algs != [] and Enum.all?(algs, &(&1 in Attesto.SigningAlg.allowed()))) do
          raise ArgumentError,
                "AttestoPhoenix.Config: jwt_bearer issuer #{inspect(issuer)} :allowed_algs must be a non-empty " <>
                  "list drawn from #{inspect(Attesto.SigningAlg.allowed())}."
        end
    end
  end

  defp validate_jwt_bearer_issuer_algs!(_entry), do: :ok

  defp validate_identity_chaining!(%__MODULE__{} = config) do
    if identity_chaining_enabled?(config) do
      opts = identity_chaining(config)
      validate_chaining_audiences!(opts)
      validate_chaining_token_types!(Keyword.get(opts, :requested_token_types, []))
      validate_chaining_lifetime!(Keyword.get(opts, :assertion_lifetime_seconds))
    end

    :ok
  end

  defp validate_chaining_audiences!(opts) do
    allowed = Keyword.get(opts, :allowed_audiences, [])
    authorize_target = Keyword.get(opts, :authorize_target)
    valid_list? = is_list(allowed) and allowed != [] and Enum.all?(allowed, &(is_binary(&1) and &1 != ""))

    if not valid_list? and is_nil(authorize_target) do
      raise ArgumentError,
            "AttestoPhoenix.Config: identity_chaining requires a non-empty :allowed_audiences " <>
              "list or an :authorize_target callback when :enabled is true."
    end
  end

  defp validate_chaining_token_types!(requested_types) do
    valid? =
      is_list(requested_types) and requested_types != [] and
        Enum.all?(requested_types, &(&1 in @supported_identity_chaining_token_types))

    if !valid? do
      raise ArgumentError,
            "AttestoPhoenix.Config: identity_chaining :requested_token_types must be a non-empty " <>
              "subset of #{inspect(@supported_identity_chaining_token_types)}."
    end
  end

  defp validate_chaining_lifetime!(lifetime) when is_integer(lifetime) and lifetime > 0, do: :ok

  defp validate_chaining_lifetime!(_lifetime) do
    raise ArgumentError,
          "AttestoPhoenix.Config: identity_chaining :assertion_lifetime_seconds must be a positive integer."
  end

  # Req is optional, so its bundled adapters are compiled only when a consumer
  # actually resolves the dependency. Keep disabled configurations Req-free,
  # but validate the selected module and callback whenever an outbound path is
  # active. A missing bundled adapter gets dependency-specific guidance;
  # invalid custom adapters get the same boot-time failure instead of waiting
  # for the first outbound request.
  defp validate_req_adapters!(%__MODULE__{} = config) do
    if client_id_metadata_enabled?(config) do
      fetcher = config |> client_id_metadata() |> Keyword.fetch!(:fetcher)

      validate_outbound_adapter!(
        fetcher,
        Req,
        :fetch,
        2,
        "client_id_metadata: [fetcher: ...]"
      )
    end

    if backchannel_logout_supported?(config) do
      validate_outbound_adapter!(
        backchannel_logout_http(config),
        AttestoPhoenix.BackChannelLogout.Req,
        :post,
        2,
        "logout: [http_client: ...]"
      )
    end

    if ciba_enabled?(config) and :ping in ciba_delivery_modes(config) do
      validate_outbound_adapter!(
        ciba_ping_http_client(config),
        AttestoPhoenix.CIBAPing.Req,
        :post,
        3,
        "ciba_ping_http_client: ..."
      )
    end

    jwt_opts = jwt_bearer(config)

    if jwt_bearer_enabled?(config) and jwt_bearer_uses_remote_jwks?(jwt_opts) do
      validate_outbound_adapter!(
        Keyword.fetch!(jwt_opts, :jwks_fetcher),
        Req,
        :fetch,
        2,
        "jwt_bearer: [jwks_fetcher: ...]"
      )
    end

    :ok
  end

  @client_id_metadata_limit_keys [
    :max_document_bytes,
    :request_timeout_ms,
    :max_concurrent_fetches,
    :max_concurrent_fetches_per_host,
    :max_fetches_per_window,
    :max_fetches_per_host_per_window,
    :fetch_rate_window_ms,
    :failure_backoff_ms,
    :max_flow_entries,
    :max_singleflight_waiters,
    :cache_max_entries,
    :cache_max_record_bytes
  ]

  defp validate_client_id_metadata_limits!(%__MODULE__{} = config) do
    opts = client_id_metadata(config)

    Enum.each(@client_id_metadata_limit_keys, fn key ->
      value = Keyword.fetch!(opts, key)

      if !(is_integer(value) and value > 0) do
        raise ArgumentError,
              "AttestoPhoenix.Config: client_id_metadata #{inspect(key)} must be a " <>
                "positive integer; got #{inspect(value)}."
      end
    end)

    :ok
  end

  defp validate_outbound_adapter!(selected, bundled, fun, arity, config_path) do
    cond do
      selected == bundled and not callback_exported?(bundled, fun, arity) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{config_path} selects the bundled " <>
                "#{inspect(bundled)}, but that adapter was not compiled because the optional " <>
                "Req dependency is unavailable. Add `{:req, \">= 0.6.1 and < 1.0.0\"}` to " <>
                "your dependencies and recompile, or configure a custom module implementing " <>
                "#{fun}/#{arity}."

      not is_atom(selected) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{config_path} must select a module implementing " <>
                "#{fun}/#{arity}; got #{inspect(selected)}."

      true ->
        case Code.ensure_loaded(selected) do
          {:error, _reason} ->
            raise ArgumentError,
                  "AttestoPhoenix.Config: #{config_path} selects #{inspect(selected)}, which cannot " <>
                    "be loaded. Configure a module implementing #{fun}/#{arity}."

          {:module, ^selected} ->
            validate_outbound_adapter_export!(selected, fun, arity, config_path)
        end
    end
  end

  defp validate_outbound_adapter_export!(selected, fun, arity, config_path) do
    case function_exported?(selected, fun, arity) do
      true ->
        :ok

      false ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{config_path} module #{inspect(selected)} does not export " <>
                "#{fun}/#{arity}."
    end
  end

  # Validate the remote fetcher at startup when a static issuer can use
  # `:jwks_uri` or discovery. With `:resolve_trusted_issuer`, issuer options are
  # known at redemption. A custom `:jwks_resolver` supplies keys directly.
  # Treat every `:jwks` value except `nil` and `false` as configured, including
  # empty collections, as in runtime key selection.
  defp jwt_bearer_uses_remote_jwks?(opts) do
    not configured?(Keyword.get(opts, :jwks_resolver)) and
      not configured?(Keyword.get(opts, :resolve_trusted_issuer)) and
      any_remote_jwks_issuer?(Keyword.get(opts, :issuers, %{}))
  end

  defp any_remote_jwks_issuer?(issuers) when is_map(issuers) do
    Enum.any?(issuers, fn {_issuer, issuer_opts} ->
      issuer_opts = normalize_jwt_issuer_opts(issuer_opts)

      not configured?(Map.get(issuer_opts, :jwks)) and
        (configured?(Map.get(issuer_opts, :jwks_uri)) or Map.get(issuer_opts, :discovery, true) == true)
    end)
  end

  defp any_remote_jwks_issuer?(_issuers), do: false

  defp normalize_jwt_issuer_opts(opts) when is_list(opts), do: Map.new(opts)
  defp normalize_jwt_issuer_opts(%{} = opts), do: opts
  defp normalize_jwt_issuer_opts(_opts), do: %{}

  defp configured?(value), do: value not in [nil, false]

  defp validate!(%__MODULE__{} = config) do
    Enum.each(@required, fn key ->
      if is_nil(Map.fetch!(config, key)) do
        raise ArgumentError,
              "AttestoPhoenix.Config: required key #{inspect(key)} is missing. " <>
                required_key_hint(key)
      end
    end)

    validate_flat_callbacks!(config)

    # Required capabilities are validated by RESOLUTION, not flat-key presence,
    # so installing a behaviour module (`:client_store`/`:principal_store`)
    # satisfies them just as a flat callback does.
    Enum.each(@required_capabilities, fn capability ->
      if is_nil(resolve_callback(config, capability)) do
        raise ArgumentError, required_capability_hint(capability)
      end
    end)

    # :audience is the access-token `aud` minted by the token endpoint and the
    # audience the protected-resource verifier requires (RFC 9068 §3 `aud`;
    # RFC 7519 §4.1.3). It is neither an @enforce_keys struct field nor a
    # required capability, so a nil value does not fail at boot — instead the
    # first mint emits a token with `aud: nil` and every protected-resource
    # verification rejects it as `:invalid_audience`, a late, whole-deployment
    # failure. Fail fast here instead. (With RFC 8707 resource handling the
    # minted `aud` may differ per request, but `config.audience` remains the
    # required default/fallback and the RS verification audience, so it must be
    # present regardless.)
    if !absolute_resource_url?(config.audience) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :audience is required and must be an absolute https URL with a " <>
              "host (no fragment). It is the access-token `aud`, the audience the " <>
              "protected-resource verifier requires (a mismatch is rejected " <>
              ":invalid_audience), and the RFC 9728 resource identifier served at " <>
              "/.well-known/oauth-protected-resource — a blank/non-URL value boots but then " <>
              "500s that endpoint. Version 4.0 no longer accepts the list form advertised by " <>
              "the 3.x typespec; configure one default here and put additional targets in " <>
              ":resource_indicators. " <>
              "Set `audience: \"https://api.example.com\"`. " <>
              "Got: #{inspect(config.audience)}."
    end

    validate_issuer!(config)
    validate_resource_indicators!(config)
    validate_resource_metadata!(config)
    validate_resource_origin!(config)
    validate_boolean_flags!(config)
    validate_nested_boolean_flags!(config)
    validate_client_id_metadata_limits!(config)
    validate_required_par_store!(config)
    validate_par_limits!(config)
    validate_interaction_ttl!(config.interaction_ttl)
    validate_pairwise_subjects!(config)
    validate_refresh_store_backend!(config)
    validate_refresh_rotation!(config)
    validate_response_modes_supported!(config.response_modes_supported)
    validate_id_token_ttl!(config.id_token_ttl)
    validate_id_token_azp!(config.id_token_azp)
    validate_userinfo_release!(config)
    validate_on_invalid_id_token_hint!(config.on_invalid_id_token_hint)
    validate_dpop_nonce!(config)
    validate_wallet_attestation_challenge_store!(config.wallet_attestation_challenge_store)
    validate_key_attestation!(config)
    validate_credential_encryption!(config)
    validate_general_keystore_classical!(config)
    validate_post_quantum_access_token_policy!(config)
    validate_access_token_keystore!(config.access_token_keystore)
    validate_authorization_grant_id_claim!(config)
    validate_authorization_code_private_context!(config)
    validate_supported_value_lists!(config)
    validate_upgrade_policies!(config)
    validate_optional_https_endpoint!(:authorization_endpoint, config.authorization_endpoint)
    validate_userinfo_endpoint!(config)
    validate_bearer_methods_supported!(config)
    validate_verifier_client_id!(config.verifier_client_id)
    validate_verifier_client_id_scheme!(config.verifier_client_id_scheme)
    validate_verifier_x5c!(Callback.config_callback(config, :verifier_x5c))
    validate_verifier_trust!(config)
    validate_verifier_dns!(config.verifier_dns)
    validate_presentation_response_mode!(config.presentation_response_mode)
    validate_verifier_dc_api!(config)
    validate_verifier_accepted_algs!(config.verifier_accepted_algs)
    validate_mtls_endpoint_aliases!(config.mtls_endpoint_aliases)
    validate_mtls_client_auth!(config)

    if config.registration_enabled and is_nil(register_client_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :register_client is required when " <>
              ":registration_enabled is true. Add a " <>
              "`register_client: &MyApp.AuthZ.register_client/1` callback " <>
              "(or install a `:registration` module implementing " <>
              "AttestoPhoenix.RegistrationStore) or set " <>
              "`registration_enabled: false` so no registration endpoint is mounted."
    end

    validate_dummy_client_secret!(config)
    validate_registration_consent!(config)
    validate_logout!(config)
    validate_ciba!(config)
    validate_session_management!(config)
    validate_registration_default_scope!(config)
    validate_registration_grant_types!(config)
    validate_jwt_bearer!(config)
    validate_identity_chaining!(config)
    validate_req_adapters!(config)
    validate_behaviour_modules!(config)
    validate_algorithm_policy!(config)
    validate_request_object_policy!(config)

    validate_path!(:oauth_path_prefix, config.oauth_path_prefix)
    validate_optional_path!(:authorize_path, config.authorize_path)
    validate_optional_path!(:token_path, config.token_path)
    validate_optional_path!(:par_path, config.par_path)
    validate_optional_path!(:revocation_path, config.revocation_path)
    validate_optional_path!(:introspection_path, config.introspection_path)
    validate_optional_path!(:registration_path, config.registration_path)
    validate_optional_path!(:userinfo_path, config.userinfo_path)
    validate_optional_path!(:device_authorization_path, config.device_authorization_path)
    validate_optional_path!(:device_verification_path, config.device_verification_path)

    validate_optional_path!(
      :backchannel_authentication_path,
      config.backchannel_authentication_path
    )

    validate_optional_path!(:end_session_path, config.end_session_path)
    validate_optional_path!(:check_session_path, config.check_session_path)

    validate_discovery_endpoints!(config)
    validate_advertised_paths_consistent!(config)
    validate_native_apps!(config)

    config
    |> default_resource_origin()
    |> Map.put(:trusted_proxies, parse_trusted_proxies!(config.trusted_proxies))
  end

  defp default_resource_origin(%__MODULE__{resource_origin: nil, htu: nil, dpop_enabled: true} = config) do
    {:ok, origin} = Attesto.URI.origin(config.audience)
    %{config | resource_origin: origin}
  end

  defp default_resource_origin(config), do: config

  @doc false
  @spec parse_trusted_proxy_cidr(term()) :: [Attesto.IPAddress.cidr()]
  def parse_trusted_proxy_cidr(cidr) when is_binary(cidr) do
    cidr
    |> normalize_cidr_entry()
    |> List.wrap()
    |> Attesto.IPAddress.parse_cidrs!()
  end

  def parse_trusted_proxy_cidr(other), do: Attesto.IPAddress.parse_cidrs!([other])

  defp parse_trusted_proxies!(proxies) when is_list(proxies) do
    Enum.map(proxies, &parse_trusted_proxy_entry!/1)
  rescue
    error in ArgumentError ->
      reraise ArgumentError,
              "AttestoPhoenix.Config: :trusted_proxies contains an invalid entry: #{Exception.message(error)}",
              __STACKTRACE__
  end

  defp parse_trusted_proxies!(other) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :trusted_proxies must be a list; got #{inspect(other)}."
  end

  defp parse_trusted_proxy_entry!(entry) when entry in [:any, :loopback], do: entry

  defp parse_trusted_proxy_entry!({ip, length} = entry)
       when is_tuple(ip) and tuple_size(ip) in [4, 8] and is_integer(length) do
    case :inet.ntoa(ip) do
      {:error, _} -> invalid_trusted_proxy!(entry)
      chars -> hd(parse_trusted_proxy_cidr("#{List.to_string(chars)}/#{length}"))
    end
  end

  defp parse_trusted_proxy_entry!(tuple) when tuple_size(tuple) == 4 do
    if valid_ip_components?(tuple, 0xFF), do: tuple, else: invalid_trusted_proxy!(tuple)
  end

  defp parse_trusted_proxy_entry!(tuple) when tuple_size(tuple) == 8 do
    if valid_ip_components?(tuple, 0xFFFF), do: tuple, else: invalid_trusted_proxy!(tuple)
  end

  defp parse_trusted_proxy_entry!(cidr) when is_binary(cidr), do: hd(parse_trusted_proxy_cidr(cidr))
  defp parse_trusted_proxy_entry!(other), do: invalid_trusted_proxy!(other)

  defp normalize_cidr_entry(entry) do
    if String.contains?(entry, "/") do
      entry
    else
      case :inet.parse_strict_address(String.to_charlist(entry)) do
        {:ok, {_, _, _, _}} -> entry <> "/32"
        {:ok, {_, _, _, _, _, _, _, _}} -> entry <> "/128"
        _other -> entry
      end
    end
  end

  defp valid_ip_components?(tuple, max) do
    tuple
    |> Tuple.to_list()
    |> Enum.all?(&(is_integer(&1) and &1 in 0..max))
  end

  defp invalid_trusted_proxy!(other) do
    raise ArgumentError, "invalid trusted proxy entry #{inspect(other)}"
  end

  defp validate_upgrade_policies!(config) do
    Enum.each(
      [
        registration_default_application_type: ["web", "native"],
        bind_unbound_refresh_families: [:reject, :configured_issuer],
        client_auth_method_validation: [:runtime, :boot],
        client_secret_auth_method_policy: [:strict, :observe]
      ],
      fn {key, choices} ->
        if Map.fetch!(config, key) not in choices do
          raise ArgumentError,
                "AttestoPhoenix.Config: #{inspect(key)} must be one of #{inspect(choices)}"
        end
      end
    )

    secret_methods? =
      Enum.any?(token_endpoint_auth_methods_supported(config), fn method ->
        method in ["client_secret_basic", "client_secret_post"]
      end)

    if client_auth_method_validation(config) == :boot and secret_methods? and
         is_nil(client_auth_method_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: advertised secret authentication requires " <>
              ":client_auth_method or ClientStore.client_auth_method/1 when " <>
              ":client_auth_method_validation is :boot"
    end

    if bind_unbound_refresh_families(config) == :configured_issuer and
         refresh_store_backend(config) != EctoRefreshStore do
      raise ArgumentError,
            "AttestoPhoenix.Config: :configured_issuer refresh migration requires " <>
              "AttestoPhoenix.Store.EctoRefreshStore or a declared Ecto-backed wrapper"
    end
  end

  defp validate_refresh_store_backend!(%{refresh_store_backend: nil}), do: :ok

  defp validate_refresh_store_backend!(%{refresh_store_backend: EctoRefreshStore, refresh_store: store}) do
    if store in [nil, Attesto.RefreshStore.ETS] or not capable_refresh_store?(store) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :refresh_store_backend requires a loadable Ecto-backed " <>
              ":refresh_store implementing insert/1, get/1, rotate/4, and revoke_family/1"
    end
  end

  defp validate_refresh_store_backend!(_config) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :refresh_store_backend must be nil or " <>
            "AttestoPhoenix.Store.EctoRefreshStore"
  end

  defp capable_refresh_store?(store) do
    is_atom(store) and not is_nil(store) and Code.ensure_loaded?(store) and
      Enum.all?(required_refresh_store_callbacks(), fn {name, arity} ->
        function_exported?(store, name, arity)
      end)
  end

  # A wrapper has to provide the required callbacks only; an optional one it
  # omits (`revoke_families/1`) is detected where it is used.
  defp required_refresh_store_callbacks do
    Attesto.RefreshStore.behaviour_info(:callbacks) -- Attesto.RefreshStore.behaviour_info(:optional_callbacks)
  end

  # RFC 9068 §2.2 access-token claims, including its referenced OIDC identity
  # and authorization claim names, plus OAuth extensions used in access tokens:
  # RFC 7800 `cnf`, RFC 8693 `act`/`may_act`, and RFC 9396
  # `authorization_details`.
  @registered_access_token_claims ~w(
    iss sub aud exp nbf iat jti
    auth_time acr amr cnf client_id scope
    name given_name family_name middle_name nickname preferred_username
    profile picture website email email_verified gender birthdate zoneinfo
    locale phone_number phone_number_verified address updated_at
    roles groups entitlements act may_act authorization_details
  )

  @library_owned_access_token_claims ~w(
    typ principal_kind claims credential_configuration_ids sid
  )

  @authorization_grant_id_claim_conflicts @registered_access_token_claims ++
                                            @library_owned_access_token_claims

  # `:authorization_code_private_context` without `:authorization_code_completion`
  # would persist host state that nothing ever reads: the issuance half of the
  # feature is only meaningful paired with the redemption half. Arity is checked
  # centrally via @flat_callback_arities; this is the cross-field rule.
  defp validate_authorization_code_private_context!(%__MODULE__{authorization_code_private_context: nil}), do: :ok

  defp validate_authorization_code_private_context!(%__MODULE__{authorization_code_completion: nil}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :authorization_code_private_context requires " <>
            ":authorization_code_completion so persisted private state is enforced."
  end

  defp validate_authorization_code_private_context!(%__MODULE__{}), do: :ok

  defp validate_authorization_grant_id_claim!(%__MODULE__{authorization_grant_id_claim: nil}), do: :ok

  defp validate_authorization_grant_id_claim!(%__MODULE__{authorization_grant_id_claim: claim})
       when is_binary(claim) and claim != "" do
    if claim in @authorization_grant_id_claim_conflicts do
      raise ArgumentError,
            "AttestoPhoenix.Config: :authorization_grant_id_claim #{inspect(claim)} collides " <>
              "with a protocol- or library-owned claim"
    end

    :ok
  end

  defp validate_authorization_grant_id_claim!(%__MODULE__{authorization_grant_id_claim: claim}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :authorization_grant_id_claim must be nil or a non-empty " <>
            "string; got #{inspect(claim)}"
  end

  defp validate_supported_value_lists!(%__MODULE__{} = config) do
    Enum.each(
      [
        scopes_supported: config.scopes_supported,
        protected_resource_scopes_supported: config.protected_resource_scopes_supported,
        grant_types_supported: config.grant_types_supported,
        token_endpoint_auth_methods_supported: config.token_endpoint_auth_methods_supported
      ],
      fn {key, value} ->
        if not valid_optional_string_list?(value) do
          raise ArgumentError,
                "AttestoPhoenix.Config: #{inspect(key)} must be nil or a list of non-empty strings"
        end
      end
    )

    case config.token_endpoint_auth_methods_supported do
      nil ->
        :ok

      methods ->
        unsupported = methods -- @supported_token_endpoint_auth_methods

        if unsupported != [] do
          raise ArgumentError,
                "AttestoPhoenix.Config: :token_endpoint_auth_methods_supported contains unsupported " <>
                  "client authentication methods: #{inspect(unsupported)}"
        end
    end
  end

  defp valid_optional_string_list?(nil), do: true

  defp valid_optional_string_list?(values) when is_list(values), do: Enum.all?(values, &(is_binary(&1) and &1 != ""))

  defp valid_optional_string_list?(_value), do: false

  defp validate_mtls_client_auth!(%__MODULE__{} = config) do
    methods = List.wrap(config.token_endpoint_auth_methods_supported)
    mtls_methods = methods -- (methods -- ["tls_client_auth", "self_signed_tls_client_auth"])

    if mtls_methods != [] and is_nil(client_mtls_metadata_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: RFC 8705 client authentication requires " <>
              ":client_mtls_metadata (or ClientStore.client_mtls_metadata/1) when " <>
              "token_endpoint_auth_methods_supported includes an mTLS method."
    end

    if "self_signed_tls_client_auth" in mtls_methods and is_nil(client_jwks_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: self_signed_tls_client_auth requires :client_jwks " <>
              "to resolve the registered x5c JWK Set."
    end

    :ok
  end

  @mtls_alias_endpoint_names ~w(
    token_endpoint
    revocation_endpoint
    introspection_endpoint
    pushed_authorization_request_endpoint
    device_authorization_endpoint
    backchannel_authentication_endpoint
  )

  defp normalize_mtls_endpoint_aliases(nil), do: nil

  defp normalize_mtls_endpoint_aliases(aliases) when is_list(aliases) do
    Map.new(aliases, fn {key, value} -> {to_string(key), value} end)
  end

  defp normalize_mtls_endpoint_aliases(aliases) when is_map(aliases) do
    Map.new(aliases, fn {key, value} -> {to_string(key), value} end)
  end

  defp normalize_mtls_endpoint_aliases(other), do: other

  defp validate_mtls_endpoint_aliases!(nil), do: :ok

  defp validate_mtls_endpoint_aliases!(aliases) when is_map(aliases) and map_size(aliases) > 0 do
    Enum.each(aliases, fn {name, url} ->
      if name not in @mtls_alias_endpoint_names or not absolute_resource_url?(url) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :mtls_endpoint_aliases entries must use a supported " <>
                "RFC 8705 endpoint name and an absolute HTTPS URL; got #{inspect({name, url})}."
      end
    end)
  end

  defp validate_mtls_endpoint_aliases!(other) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :mtls_endpoint_aliases must be a non-empty map/keyword list or nil; " <>
            "got #{inspect(other)}."
  end

  # `:native_apps` carries exactly three members, all booleans, and one of them
  # (`:loopback_redirect`) is an opt-OUT: it is the switch an operator reaches
  # for to FORBID the RFC 8252 §7.3 relaxation. A silently-ignored value there
  # fails open - the operator believes the relaxation is off while the server
  # still grants it - so a non-boolean value and an unrecognized member
  # (a typo'd `:loopbak_redirect`, say) are refused at boot rather than at the
  # first authorization request.
  #
  # This matters more here than for the library's opt-IN flags, where an
  # unreadable value merely leaves a feature off. `native_apps: [loopback_redirect:
  # System.get_env("...", "false")]` is an ordinary `runtime.exs` shape and
  # yields the string `"false"`, which is exactly the case that must not be
  # mistaken for "enabled".
  @native_apps_members Keyword.keys(@native_apps_defaults)

  defp validate_native_apps!(%__MODULE__{} = config) do
    opts = native_apps(config)

    Enum.each(opts, fn {key, value} ->
      cond do
        key not in @native_apps_members ->
          raise ArgumentError,
                "AttestoPhoenix.Config: unknown :native_apps option #{inspect(key)}; " <>
                  "expected one of #{inspect(@native_apps_members)}"

        not is_boolean(value) ->
          raise ArgumentError,
                "AttestoPhoenix.Config: :native_apps #{inspect(key)} must be true or false, " <>
                  "got #{inspect(value)}"

        true ->
          :ok
      end
    end)

    :ok
  end

  defp validate_resource_indicators!(%__MODULE__{} = config) do
    opts = resource_indicators(config)
    static = opts |> Keyword.get(:allowed_resources, []) |> List.wrap()

    case Enum.find(static, &(not ResourceIndicator.valid_indicator?(&1))) do
      nil ->
        :ok

      invalid ->
        raise ArgumentError,
              "AttestoPhoenix.Config: every :resource_indicators :allowed_resources entry " <>
                "must be a non-empty absolute URI with no fragment; got #{inspect(invalid)}."
    end
  end

  # RFC 9728 §5.1: when set, :resource_metadata is rendered as a quoted
  # `resource_metadata` auth-param pointing at the metadata document, so it must
  # be an absolute URL with a host and no fragment (a relative/malformed value
  # would emit an unusable challenge). `URI.new/1` rejects RFC 3986-invalid input
  # (whitespace, controls, bad percent-encoding). Fail fast at build time.
  defp validate_resource_metadata!(config) do
    rm = config.resource_metadata

    if is_nil(rm) or absolute_resource_url?(rm) do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :resource_metadata, when set, must be an absolute https URL with a " <>
              "host and no fragment (the RFC 9728 protected-resource metadata document advertised " <>
              "in the WWW-Authenticate challenge); got #{inspect(rm)}."
    end
  end

  # The protected-resource DPoP `htu` is this origin followed by the request
  # path (RFC 9449 §4.3), so only a bare https origin composes into a target
  # URI: a path would sit in front of every request path, and userinfo, query,
  # and fragment have no place in an `htu`. The same rule as
  # `Attesto.Plug.Authenticate`'s `:origin`. `:htu` already builds every target
  # URI, so a value here next to it would never be read.
  defp validate_resource_origin!(%__MODULE__{resource_origin: nil}), do: :ok

  defp validate_resource_origin!(%__MODULE__{resource_origin: origin, htu: htu}) do
    if !resource_origin?(origin) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :resource_origin, when set, must be an https URL with a host, an " <>
              "optional port, and no path, userinfo, query, or fragment " <>
              "(e.g. \"https://api.example.com\"); got #{inspect(origin)}."
    end

    if !is_nil(htu) do
      raise ArgumentError,
            "AttestoPhoenix.Config: set either :resource_origin or :htu, not both; " <>
              ":htu builds every DPoP target URI, including the protected-resource one."
    end

    :ok
  end

  defp resource_origin?(origin), do: Attesto.URI.origin?(origin)

  # The rule is core's (`Attesto.AuthorizationRequest.response_modes!/1`); this
  # runs it at boot and names the configuration key.
  defp validate_response_modes_supported!(modes) do
    Attesto.AuthorizationRequest.response_modes!(modes)
    :ok
  rescue
    error in ArgumentError ->
      reraise ArgumentError, "AttestoPhoenix.Config: :" <> Exception.message(error), __STACKTRACE__
  end

  defp validate_on_invalid_id_token_hint!(mode) when mode in [:reject, :terminate_session], do: :ok

  defp validate_on_invalid_id_token_hint!(mode) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :on_invalid_id_token_hint must be :reject or :terminate_session; got #{inspect(mode)}."
  end

  # The rule is `Userinfo.validate_release!/3`; this runs it at boot and names
  # the module.
  defp validate_userinfo_release!(config) do
    Userinfo.validate_release!(
      config.userinfo_scope_claims,
      config.userinfo_always_claims,
      config.claims_supported
    )
  rescue
    error in ArgumentError ->
      reraise ArgumentError, "AttestoPhoenix.Config: " <> Exception.message(error), __STACKTRACE__
  end

  # `Attesto.IDToken.mint/4` only shortens its own ceiling, so a larger value
  # here would be silently clamped. Refuse it at boot instead. The ceiling is
  # core's; it is read, not restated.
  defp validate_id_token_ttl!(ttl) do
    max = Attesto.IDToken.max_lifetime_seconds()

    if is_integer(ttl) and ttl > 0 and ttl <= max do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :id_token_ttl must be a positive integer not exceeding " <>
              "#{max} seconds; got #{inspect(ttl)}."
    end
  end

  defp validate_id_token_azp!(mode) when mode in [:never, :always], do: :ok

  defp validate_id_token_azp!(mode) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :id_token_azp must be :never or :always; got #{inspect(mode)}."
  end

  defp validate_refresh_rotation!(%__MODULE__{} = config) do
    grace = config.refresh_token_rotation_grace_seconds
    ttl = config.refresh_token_ttl
    sweep_interval_ms = config.sweep_interval_ms

    validate_refresh_token_ttl!(ttl)
    validate_refresh_max_lifetime!(config.refresh_token_max_lifetime)
    validate_refresh_expiration_metadata!(config.refresh_token_expiration_metadata)
    validate_refresh_grace!(grace, ttl)
    validate_sweep_interval!(sweep_interval_ms)
    validate_refresh_successor_secret!(config, grace)
    validate_refresh_sweeper!(config, grace, sweep_interval_ms)

    :ok
  end

  defp validate_refresh_token_ttl!(ttl) when is_integer(ttl) and ttl > 0 do
    if ttl > @max_refresh_token_ttl_seconds do
      raise ArgumentError,
            "AttestoPhoenix.Config: :refresh_token_ttl must not exceed " <>
              "#{@max_refresh_token_ttl_seconds} seconds."
    end
  end

  defp validate_refresh_token_ttl!(ttl) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :refresh_token_ttl must be a positive integer; got #{inspect(ttl)}."
  end

  defp validate_refresh_grace!(grace, ttl) when is_integer(grace) and grace >= 0 do
    if grace > ttl do
      raise ArgumentError,
            "AttestoPhoenix.Config: :refresh_token_rotation_grace_seconds must not exceed " <>
              ":refresh_token_ttl."
    end
  end

  defp validate_refresh_grace!(grace, _ttl) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :refresh_token_rotation_grace_seconds must be a " <>
            "non-negative integer; got #{inspect(grace)}."
  end

  defp validate_refresh_max_lifetime!(nil), do: :ok

  defp validate_refresh_max_lifetime!(ttl) when is_integer(ttl) and ttl > 0 and ttl <= @max_refresh_token_ttl_seconds,
    do: :ok

  defp validate_refresh_max_lifetime!(_invalid),
    do:
      raise(
        ArgumentError,
        "AttestoPhoenix.Config: :refresh_token_max_lifetime must be a positive integer not exceeding 2147483647 or nil."
      )

  @spec validate_refresh_expiration_metadata!(term()) :: :ok | no_return()
  defp validate_refresh_expiration_metadata!(value) when is_boolean(value), do: :ok

  defp validate_refresh_expiration_metadata!(_invalid),
    do: raise(ArgumentError, "AttestoPhoenix.Config: :refresh_token_expiration_metadata must be a boolean.")

  defp validate_sweep_interval!(nil), do: :ok
  defp validate_sweep_interval!(interval) when is_integer(interval) and interval > 0, do: :ok

  defp validate_sweep_interval!(interval) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :sweep_interval_ms must be a positive integer or nil; got " <>
            "#{inspect(interval)}."
  end

  # PostgreSQL's unquoted schema identifiers are ASCII-ish, begin with a
  # letter or underscore, and are limited to NAMEDATALEN - 1 (63) bytes. Keep
  # this setting conservative: Ecto interpolates it as a schema prefix for all
  # generated stores, so accepting punctuation, whitespace, or quoted names
  # would make migrations and runtime queries disagree.
  @doc false
  @spec validate_schema_prefix!(term()) :: :ok | no_return()
  def validate_schema_prefix!(nil), do: :ok

  def validate_schema_prefix!(prefix) when is_binary(prefix) do
    cond do
      prefix == "" ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :schema_prefix must be nil or a non-empty " <>
                "PostgreSQL schema identifier (lowercase ASCII letters, digits, and " <>
                "underscores; maximum #{@max_schema_prefix_bytes} bytes)."

      byte_size(prefix) > @max_schema_prefix_bytes ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :schema_prefix must be at most " <>
                "#{@max_schema_prefix_bytes} bytes (PostgreSQL identifier limit); " <>
                "received #{byte_size(prefix)} bytes."

      prefix == "information_schema" or String.starts_with?(prefix, "pg_") ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :schema_prefix #{inspect(prefix)} is a reserved " <>
                "PostgreSQL system schema; choose an application-owned schema."

      not Regex.match?(~r/\A[a-z_][a-z0-9_]*\z/, prefix) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :schema_prefix must be a conservative PostgreSQL " <>
                "schema identifier (lowercase ASCII letters, digits, and underscores; " <>
                "must begin with a letter or underscore)."

      true ->
        :ok
    end
  end

  def validate_schema_prefix!(_prefix) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :schema_prefix must be nil or a conservative PostgreSQL " <>
            "schema identifier (lowercase ASCII letters, digits, and underscores; maximum " <>
            "#{@max_schema_prefix_bytes} bytes); received an invalid value."
  end

  defp reject_legacy_table_prefix!(opts) when is_map(opts) do
    if Map.has_key?(opts, :table_prefix) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :table_prefix was removed in 3.0. In 2.x it " <>
              "did not identify one runtime layout: generated migrations could " <>
              "use literal names in public, while most stores queried canonical " <>
              "public tables and only the CIBA store and sweeper used it as an " <>
              "Ecto schema prefix. Rename it to :schema_prefix only after " <>
              "inventorying and migrating verified sources before booting."
    end
  end

  defp reject_removed_body_guard!(opts) when is_map(opts) do
    if Map.has_key?(opts, :oauth_body_guard) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :oauth_body_guard was removed in 4.22. A protocol request " <>
              "whose body was not read by AttestoPhoenix.DuplicateParameterGuard.read_body/2 " <>
              "is always refused. Set that function as the :body_reader of the endpoint's " <>
              "Plug.Parsers and delete the option."
    end
  end

  defp reject_malformed_prefix_keys!(opts) when is_map(opts) do
    cond do
      Map.has_key?(opts, "schema_prefix") ->
        raise ArgumentError,
              "AttestoPhoenix.Config: string key \"schema_prefix\" is not supported; " <>
                "use the atom key :schema_prefix in a keyword list or map."

      Map.has_key?(opts, "table_prefix") ->
        raise ArgumentError,
              "AttestoPhoenix.Config: string key \"table_prefix\" is a legacy 2.x " <>
                "setting; remove it and use the atom key :schema_prefix after the 3.0 cutover."

      true ->
        :ok
    end
  end

  defp reject_malformed_prefix_keys!(opts) when is_list(opts) do
    cond do
      Enum.any?(opts, fn
        {"schema_prefix", _value} -> true
        _other -> false
      end) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: string key \"schema_prefix\" is not supported; " <>
                "use the atom key :schema_prefix in a keyword list or map."

      Enum.any?(opts, fn
        {"table_prefix", _value} -> true
        _other -> false
      end) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: string key \"table_prefix\" is a legacy 2.x " <>
                "setting; remove it and use the atom key :schema_prefix after the 3.0 cutover."

      true ->
        :ok
    end
  end

  # AttestoPhoenix 2.x Ecto stores also accepted a package-level
  # `config :attesto_phoenix, :table_prefix` setting. Presence is the signal,
  # including an explicitly configured nil: silently treating that key as the
  # public schema would make a mixed 2.x/3.0 deployment ambiguous.
  defp reject_legacy_global_table_prefix! do
    if match?({:ok, _value}, Application.fetch_env(:attesto_phoenix, :table_prefix)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: config :attesto_phoenix, :table_prefix was " <>
              "removed in 3.0. The 2.x value did not identify one runtime layout: " <>
              "generated migrations could use literal names in public, while most " <>
              "stores queried canonical public tables and only the CIBA store and " <>
              "sweeper used it as an Ecto schema prefix. Remove the key, inventory " <>
              "and migrate verified sources, configure :schema_prefix under the " <>
              "host AttestoPhoenix.Config, and complete the 3.0 table cutover " <>
              "before booting."
    end
  end

  defp validate_refresh_successor_secret!(config, grace) when grace > 0 do
    if refresh_store_backend(config) == EctoRefreshStore and
         not AttestoPhoenix.RefreshSuccessorCipher.configured?() do
      raise ArgumentError,
            "AttestoPhoenix.Config: AttestoPhoenix.Store.EctoRefreshStore with a non-zero " <>
              ":refresh_token_rotation_grace_seconds requires " <>
              "config :attesto_phoenix, :refresh_successor_secret to be at least 32 bytes. " <>
              "Load one stable value in config/runtime.exs and keep it identical across " <>
              "nodes and deployments, or set :refresh_token_rotation_grace_seconds to 0 " <>
              "for strict immediate reuse handling."
    end
  end

  defp validate_refresh_successor_secret!(_config, _grace), do: :ok

  defp validate_refresh_sweeper!(config, grace, nil) when grace > 0 do
    if refresh_store_backend(config) == EctoRefreshStore do
      raise ArgumentError,
            "AttestoPhoenix.Config: AttestoPhoenix.Store.EctoRefreshStore with a non-zero " <>
              ":refresh_token_rotation_grace_seconds requires a positive :sweep_interval_ms " <>
              "and supervision of AttestoPhoenix.Store.Sweeper (or an equivalent cleanup job)."
    end
  end

  defp validate_refresh_sweeper!(_config, _grace, _sweep_interval_ms), do: :ok

  @strict_boolean_keys [
    :openid_provider,
    :claims_parameter_supported,
    :require_nonce,
    :require_pkce,
    :require_pushed_authorization_requests,
    :authorization_response_iss,
    :require_https,
    :dpop_enabled,
    :dpop_bound_access_tokens_required,
    :post_quantum_signatures,
    :dpop_nonce_required,
    :mtls_enabled,
    :registration_enabled
  ]

  @strict_nested_boolean_keys [
    client_id_metadata: [:enabled, :allow_loopback, :require_same_origin_redirect_uri],
    jwt_bearer: [:enabled],
    identity_chaining: [:enabled],
    device_authorization: [:enabled],
    ciba: [
      :enabled,
      :require_signed_request,
      :require_binding_message,
      :user_code_parameter_supported,
      :enforce_fapi_alg_policy
    ],
    logout: [:enabled],
    session_management: [:enabled]
  ]

  defp validate_boolean_flags!(%__MODULE__{} = config) do
    Enum.each(@strict_boolean_keys, fn key ->
      value = Map.fetch!(config, key)

      if not is_boolean(value) do
        raise ArgumentError,
              "AttestoPhoenix.Config: #{inspect(key)} must be true or false; got " <>
                "#{inspect(value)}."
      end
    end)

    :ok
  end

  defp validate_nested_boolean_flags!(%__MODULE__{} = config) do
    Enum.each(@strict_nested_boolean_keys, fn {group, keys} ->
      options = Map.fetch!(config, group)
      Enum.each(keys, &validate_nested_boolean!(group, options, &1))
    end)

    :ok
  end

  defp validate_nested_boolean!(group, options, key) do
    value = Keyword.fetch!(options, key)

    if not is_boolean(value) do
      raise ArgumentError,
            "AttestoPhoenix.Config: #{inspect(group)} #{inspect(key)} must be true or false; " <>
              "got #{inspect(value)}."
    end
  end

  defp validate_dpop_nonce!(%__MODULE__{} = config) do
    if config.dpop_bound_access_tokens_required and not config.dpop_enabled do
      raise ArgumentError,
            "AttestoPhoenix.Config: :dpop_bound_access_tokens_required cannot be true when " <>
              ":dpop_enabled is false."
    end

    if config.dpop_nonce_required and not config.dpop_enabled do
      raise ArgumentError,
            "AttestoPhoenix.Config: :dpop_nonce_required cannot be true when " <>
              ":dpop_enabled is false."
    end

    if config.dpop_nonce_required do
      validate_dpop_nonce_store!(config.nonce_store)
    end

    :ok
  end

  # A required PAR policy must have a one-step atomic claim primitive. A
  # fetch-only store can support the optional login/consent flow, but allowing
  # it when PAR is mandatory turns a replayable request_uri into a successful
  # authorization more than once. Keep the neutral optional-PAR behavior
  # unchanged, including the default ETS store.
  defp validate_required_par_store!(%__MODULE__{require_pushed_authorization_requests: true} = config) do
    store = config.par_store || ETS

    if valid_required_par_store?(store), do: :ok, else: invalid_required_par_store!(store)
  end

  defp validate_required_par_store!(_config), do: :ok

  # OIDC Core §8.1: a pairwise `sub` is only as unguessable as the salt, and a
  # client that is pairwise with no salt could not be issued a `sub` at all.
  # The salt rule is core's (`Attesto.PairwiseSubject.valid_salt?/1`).
  defp validate_pairwise_subjects!(%__MODULE__{pairwise_subject_salt: salt} = config) do
    cond do
      not is_nil(salt) and not Attesto.PairwiseSubject.valid_salt?(salt) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :pairwise_subject_salt must be a binary of at least " <>
                "#{Attesto.PairwiseSubject.min_salt_bytes()} bytes."

      is_nil(salt) and not is_nil(resolve_callback(config, :client_subject_type)) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :client_subject_type is configured, so a client can be pairwise; " <>
                "set :pairwise_subject_salt to a stable secret of at least " <>
                "#{Attesto.PairwiseSubject.min_salt_bytes()} bytes."

      true ->
        :ok
    end
  end

  @max_interaction_ttl 3600

  defp validate_interaction_ttl!(ttl) when is_integer(ttl) and ttl > 0 and ttl <= @max_interaction_ttl, do: :ok

  defp validate_interaction_ttl!(ttl) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :interaction_ttl must be a positive integer not exceeding " <>
            "#{@max_interaction_ttl} seconds; got #{inspect(ttl)}."
  end

  defp validate_par_limits!(%__MODULE__{} = config) do
    Enum.each(
      [
        :par_max_entries,
        :interaction_max_entries,
        :par_max_record_bytes,
        :device_code_max_entries,
        :device_code_max_entries_per_client
      ],
      fn key ->
        value = Map.fetch!(config, key)

        if !(is_integer(value) and value > 0) do
          raise ArgumentError,
                "AttestoPhoenix.Config: #{key} must be a positive integer; got #{inspect(value)}."
        end
      end
    )

    :ok
  end

  defp valid_required_par_store?(module) when is_atom(module) do
    case Code.ensure_loaded(module) do
      {:module, ^module} ->
        Enum.all?(
          [{:put, 3}, {:fetch, 1}, {:take, 1}],
          &function_exported?(module, elem(&1, 0), elem(&1, 1))
        )

      _ ->
        false
    end
  end

  defp invalid_required_par_store!(store) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :require_pushed_authorization_requests is true, so " <>
            ":par_store must be a loadable module exporting put/3, fetch/1, and atomic take/1; " <>
            "got #{inspect(store)}."
  end

  defp validate_dpop_nonce_store!(store) when is_atom(store) and not is_nil(store) do
    case Code.ensure_loaded(store) do
      {:error, _reason} ->
        invalid_dpop_nonce_store!(store)

      {:module, ^store} ->
        issue? = function_exported?(store, :issue, 2) or function_exported?(store, :issue, 1)
        valid? = function_exported?(store, :valid?, 2) or function_exported?(store, :valid?, 1)

        if issue? and valid? do
          :ok
        else
          invalid_dpop_nonce_store!(store)
        end
    end
  end

  defp validate_dpop_nonce_store!(store) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :dpop_nonce_required is true, so :nonce_store must " <>
            "select a capable module; got #{inspect(store)}."
  end

  defp invalid_dpop_nonce_store!(store) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :dpop_nonce_required is true, but :nonce_store " <>
            "#{inspect(store)} is not a loadable nonce store. Configure a module exporting " <>
            "issue/1 and valid?/1, or the config-aware issue/2 and valid?/2 callbacks."
  end

  @spec validate_wallet_attestation_challenge_store!(term()) :: :ok | no_return()
  defp validate_wallet_attestation_challenge_store!(nil), do: :ok

  defp validate_wallet_attestation_challenge_store!(store) do
    valid? =
      is_atom(store) and Code.ensure_loaded?(store) and
        (function_exported?(store, :issue, 1) or function_exported?(store, :issue, 2)) and
        (function_exported?(store, :valid?, 1) or function_exported?(store, :valid?, 2))

    if not valid? do
      raise ArgumentError,
            "AttestoPhoenix.Config: :wallet_attestation_challenge_store must export issue/1 and valid?/1, " <>
              "or config-aware issue/2 and valid?/2; got #{inspect(store)}."
    end

    :ok
  end

  defp validate_key_attestation!(%__MODULE__{} = config) do
    required = config.require_key_attestation

    if required not in [nil, false, true] do
      raise ArgumentError,
            "AttestoPhoenix.Config: :require_key_attestation must be true, false, or nil; " <>
              "got #{inspect(required)}."
    end

    if required == true and not usable_key_attestation_jwks?(config.key_attestation_trusted_jwks) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :require_key_attestation is true, but " <>
              ":key_attestation_trusted_jwks does not contain a usable trusted public key. " <>
              "Configure a non-empty RFC 7517 JWK Set, public JWK map, or list of public " <>
              "JWK maps accepted by the key-attestation verifier."
    end

    :ok
  end

  defp usable_key_attestation_jwks?(jwks) do
    jwks
    |> Attesto.JWS.verification_candidates(
      accepted_algs: Attesto.SigningAlg.fapi_algs(),
      fapi?: true,
      malformed_key: :reject_set
    )
    |> Enum.any?()
  end

  # RFC 6750 §2.1/§2.2: the access-token presentation methods
  # `AttestoPhoenix.Plug.Authenticate` actually accepts. The §2.3 URI query
  # method is deliberately excluded: the plug never accepts a query-presented
  # token, so advertising `"query"` would name a method the library cannot
  # honour - the same metadata-accuracy defect this field fixes, inverted - and
  # RFC 6750 §2.3 itself says the query method SHOULD NOT be used.
  @bearer_methods ["header", "body"]

  # RFC 9728 §2 `bearer_methods_supported` must describe exactly what the resource
  # server accepts, so it must be a non-empty list of DISTINCT methods drawn from
  # `@bearer_methods`. An empty list, a duplicate, or an unaccepted method (e.g.
  # `"query"`, `"cookie"`) would advertise a contract the resource cannot honour
  # (a conformant client could select a rejected method).
  defp validate_bearer_methods_supported!(%{} = config) do
    methods = Callback.config_callback(config, :bearer_methods_supported)

    if is_list(methods) and methods != [] and methods == Enum.uniq(methods) and
         Enum.all?(methods, &(&1 in @bearer_methods)) do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :bearer_methods_supported must be a non-empty list of distinct " <>
              "RFC 6750 token-presentation methods accepted by AttestoPhoenix.Plug.Authenticate " <>
              "(#{inspect(@bearer_methods)}); got #{inspect(methods)}."
    end
  end

  # RFC 9728 §1.2/§2: the protected-resource identifier (and its metadata URL) is
  # an `https` URL with a host and no fragment, with valid RFC 3986 §2.1
  # percent-encoding. `URI.new/1` (unlike `URI.parse/1`) rejects whitespace/
  # control characters; the leading check rejects a `%` that is not the start of a
  # `%HH` triplet (which `URI.new/1` still admits). (The RFC 8707 jwt-bearer
  # request `resource` permits any scheme per §2.1 and is validated separately in
  # `AttestoPhoenix.AuthorizationServer.Token`.)
  defp absolute_resource_url?(url), do: Attesto.URI.https_identifier?(url)

  # RFC 8414 §2 and OpenID Connect Discovery §3 require an HTTPS issuer and
  # prohibit query and fragment components. A path is valid at the protocol
  # layer; the bundled router's origin-only limitation is documented at its
  # route-mount API because Config can also support host-mounted routes.
  defp validate_issuer!(%__MODULE__{issuer: issuer}) do
    valid? =
      try do
        valid_issuer?(issuer)
      rescue
        FunctionClauseError -> false
      end

    if !valid? do
      raise ArgumentError,
            "AttestoPhoenix.Config: :issuer must be an absolute URL using the https scheme, with a host " <>
              "and no query or fragment; got #{inspect(issuer)}."
    end
  end

  @spec valid_issuer?(term()) :: boolean()
  defp valid_issuer?(issuer), do: Attesto.URI.issuer_identifier?(issuer)

  defp validate_optional_https_endpoint!(_key, nil), do: :ok

  defp validate_optional_https_endpoint!(key, value) do
    if absolute_resource_url?(value) do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: #{inspect(key)}, when set, must be an absolute https URL " <>
              "with a host and no fragment; got #{inspect(value)}."
    end
  end

  defp validate_userinfo_endpoint!(%__MODULE__{userinfo_endpoint: :derived} = config) do
    derived = userinfo_endpoint_url(config)

    cond do
      not absolute_resource_url?(derived) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :userinfo_endpoint resolves to an invalid derived URL; " <>
                "expected an absolute https URL with a host and no fragment, got: #{inspect(derived)}"

      not URLComparison.same_https_origin?(derived, config.issuer) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: userinfo_endpoint: :derived must remain on the :issuer " <>
                "origin; use an explicit HTTPS URL for an external or host-owned UserInfo " <>
                "endpoint, got: #{inspect(derived)}"

      true ->
        :ok
    end
  end

  defp validate_userinfo_endpoint!(%__MODULE__{userinfo_endpoint: value}) do
    validate_optional_https_endpoint!(:userinfo_endpoint, value)
  end

  # ── Boot-time discovery-document safety guard ────────────────────────────
  #
  # A discovery document that omits a required endpoint - or advertises an
  # endpoint at a path the router does not mount - is a "silent" failure: the
  # document still serializes and is served 200, but a conformant client reading
  # it (RFC 8414 §2 for the OAuth metadata, OpenID Connect Discovery §3 for the
  # OpenID configuration) is misdirected to a missing or wrong endpoint and the
  # flow breaks with no error on the server. The motivating regression: the
  # RFC 8414 document once omitted `authorization_endpoint` (RFC 8414 §2 REQUIRES
  # it for the authorization-code flow) because the controller never supplied it,
  # so an OAuth client that reads RFC 8414 rather than OpenID Discovery (the
  # ChatGPT MCP connector) got a document missing a required endpoint. The two
  # checks below promote that class of failure from "ships a broken document" to
  # "fails fast at boot", matching how the required-key validation above already
  # fails `new/1` with an `ArgumentError`.

  # The discovery endpoints this library is responsible for deriving and that a
  # conformant authorization-code / OpenID Provider discovery document MUST carry
  # (RFC 8414 §2: `issuer`, `authorization_endpoint`, `token_endpoint`,
  # `jwks_uri`; OpenID Connect Discovery §3 requires the same set). Each entry is
  # `{member_name, resolver}` where the resolver derives the advertised value
  # from this config; the library owns every one of them (they are derived from
  # `:issuer` and the resolved endpoint paths), so every one MUST resolve to a
  # non-nil absolute HTTPS URL or the document would silently omit or
  # mis-advertise a required member.
  @required_discovery_endpoints [
    {"issuer", &__MODULE__.issuer/1},
    {"authorization_endpoint", &__MODULE__.authorize_endpoint_url/1},
    {"token_endpoint", &__MODULE__.token_endpoint_url/1},
    {"jwks_uri", &__MODULE__.jwks_uri/1}
  ]

  @doc false
  @spec issuer(t()) :: String.t() | nil
  def issuer(%__MODULE__{issuer: issuer}), do: issuer

  # Check #1: every required discovery endpoint must resolve to a non-nil
  # absolute URL. Because all of them are derived from `:issuer` (directly, or
  # via `Attesto.Config.append_endpoint_path/2` with a resolved path), the
  # realistic failure mode is an
  # `:issuer` that is not an absolute URL with a scheme and host (e.g.
  # `"issuer.example"` or `"/oauth"`): endpoint derivation then yields a path-only,
  # host-less endpoint URL, and the discovery document advertises an endpoint a
  # client cannot resolve. Validating the derived URLs (not just `:issuer`) also
  # guards against any future regression where a resolver returns nil/empty.
  defp validate_discovery_endpoints!(%__MODULE__{} = config) do
    Enum.each(@required_discovery_endpoints, fn {member, resolver} ->
      url = resolver.(config)

      if not absolute_resource_url?(url) do
        raise ArgumentError,
              "AttestoPhoenix.Config: the discovery document would advertise a missing " <>
                "or non-absolute #{member} (#{inspect(url)}). RFC 8414 §2 / OpenID Connect " <>
                "Discovery §3 require #{member} to be an absolute URL. This is almost always " <>
                "an :issuer that is not an absolute https URL (got #{inspect(config.issuer)}); " <>
                "set :issuer to the full origin, e.g. \"https://api.example\"."
      end
    end)
  end

  # The OAuth endpoint members whose advertised path the router mounts, paired
  # with the resolver that yields the advertised path and the canonical tail the
  # router appends under its own `/oauth` mount prefix. The macro's discovery
  # routes and this library's `jwks_uri` are not relocated by
  # `:oauth_path_prefix`, so they are not in this set. The authorization
  # endpoint is excluded because the host MAY serve it off-server via the
  # `:authorization_endpoint` absolute-URL override (it runs the host login UI),
  # which the router does not mount.
  @mounted_oauth_endpoints [
    {:token_path, &__MODULE__.token_path/1, @token_tail},
    {:par_path, &__MODULE__.par_path/1, @par_tail},
    {:revocation_path, &__MODULE__.revocation_path/1, @revocation_tail},
    {:introspection_path, &__MODULE__.introspection_path/1, @introspection_tail},
    {:registration_path, &__MODULE__.registration_path/1, @registration_tail},
    {:userinfo_path, &__MODULE__.userinfo_path/1, @userinfo_tail}
  ]

  # Check #2: detect an `:oauth_path_prefix` vs explicit-override mismatch that
  # the router provably cannot serve.
  #
  # The router macro (`AttestoPhoenix.Router.attesto_routes/1`) mounts EVERY
  # OAuth endpoint at a single shared prefix - a compile-time `"/oauth" <> tail`
  # joined under the macro's own `:prefix` option - so the mounted routes always
  # share one common mount tree and each ends in its canonical tail. The router's
  # macro `:prefix` is invisible at config-build time, so a full
  # advertised-vs-mounted cross-check is impossible here (the override could be
  # exactly where the host mounted the route by hand). What IS provable is the
  # discovery document's INTERNAL consistency: the host having committed to a
  # non-default `:oauth_path_prefix` (a deliberate "all my OAuth endpoints live
  # under this prefix" statement) AND then advertising one endpoint OUTSIDE that
  # prefix via an explicit per-endpoint override.
  #
  # We deliberately scope the check to a NON-DEFAULT `:oauth_path_prefix`. A
  # per-endpoint override is a documented, legitimate feature (the integrator's
  # "explicit endpoint overrides plus sane defaults"); flagging every override
  # would break that contract and contradict "do not invent constraints". But
  # once a host sets a custom prefix, an override that does not sit under it is
  # a precise silent mismatch: discovery advertises that endpoint under a
  # different prefix than its siblings (and than the prefix
  # the host declared), while the router mounts them all together, so a client is
  # misdirected to a route that is not served. That divergence is provable from
  # the config alone, so we raise.
  @default_oauth_path_prefix "/oauth"

  defp validate_advertised_paths_consistent!(%__MODULE__{oauth_path_prefix: @default_oauth_path_prefix}), do: :ok

  defp validate_advertised_paths_consistent!(%__MODULE__{} = config) do
    prefix = String.trim_trailing(to_string(config.oauth_path_prefix), "/")

    Enum.each(@mounted_oauth_endpoints, fn {key, resolver, tail} ->
      path = resolver.(config)
      derived = Endpoints.join_path(config.oauth_path_prefix, tail)

      # Consistent iff the advertised path is the prefix-derived path, or at
      # least sits under the declared prefix (an override that merely renames the
      # tail but keeps the prefix is still mounted under the same tree). A path
      # that leaves the prefix entirely is the provable divergence.
      under_prefix? = path == derived or String.starts_with?(path, prefix <> "/")

      if not under_prefix? do
        raise ArgumentError,
              "AttestoPhoenix.Config: #{inspect(key)} advertises #{inspect(path)}, which sits " <>
                "outside the configured :oauth_path_prefix #{inspect(config.oauth_path_prefix)} " <>
                "(the prefix-derived path is #{inspect(derived)}). The router mounts every OAuth " <>
                "endpoint under one shared prefix, so an override that leaves that tree is " <>
                "advertised at a path the router does not serve - the exact silent discovery " <>
                "mismatch this guard prevents. Either drop the #{inspect(key)} override so the " <>
                "endpoint derives from :oauth_path_prefix, or set :oauth_path_prefix to the prefix " <>
                "you actually mount the routes under (and mount via `attesto_routes(prefix: ...)`)."
      end
    end)
  end

  # The required (non-optional) behaviour callbacks each installed
  # behaviour-module Config key must export. A module installed under the key
  # must be loadable and export every `{function, arity}` here, so a typo'd or
  # partial module fails fast at boot rather than silently resolving to `nil`
  # at request time. Optional behaviour callbacks are not listed: a module may
  # omit them and the resolver falls through to `nil` (the consumer's
  # fail-closed default), so they are not boot errors.
  @behaviour_required %{
    client_store: [load_client: 1, verify_client_secret: 2],
    principal_store: [load_principal: 1],
    consent_policy: [],
    scope_policy: [],
    event_sink: [on_event: 1],
    registration: [register_client: 1],
    claims_provider: []
  }

  defp validate_algorithm_policy!(%__MODULE__{} = config) do
    if !is_boolean(config.client_auth_enforce_fapi_alg_policy) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :client_auth_enforce_fapi_alg_policy must be a boolean; " <>
              "got #{inspect(config.client_auth_enforce_fapi_alg_policy)}."
    end

    validate_signing_algorithm_list!(
      ":client_auth_signing_algs",
      config.client_auth_signing_algs
    )

    if config.client_auth_enforce_fapi_alg_policy do
      validate_fapi_algorithm_list!(
        ":client_auth_signing_algs",
        config.client_auth_signing_algs
      )
    end

    ciba_opts = ciba(config)
    ciba_enforcement = Keyword.get(ciba_opts, :enforce_fapi_alg_policy)
    ciba_require_signed_request = Keyword.get(ciba_opts, :require_signed_request)

    if !is_boolean(ciba_require_signed_request) do
      raise ArgumentError,
            "AttestoPhoenix.Config: ciba: [:require_signed_request] must be a boolean; " <>
              "got #{inspect(ciba_require_signed_request)}."
    end

    if !is_boolean(ciba_enforcement) do
      raise ArgumentError,
            "AttestoPhoenix.Config: ciba: [:enforce_fapi_alg_policy] must be a boolean; " <>
              "got #{inspect(ciba_enforcement)}."
    end

    ciba_algs = Keyword.get(ciba_opts, :request_signing_algs)
    validate_signing_algorithm_list!("ciba: [:request_signing_algs]", ciba_algs)

    if ciba_enforcement do
      validate_fapi_algorithm_list!(
        "ciba: [:request_signing_algs]",
        ciba_algs,
        @fapi_ciba_signing_algs,
        "FAPI-CIBA"
      )
    end

    :ok
  end

  defp validate_signing_algorithm_list!(label, algs) when is_list(algs) and algs != [] do
    supported = Attesto.SigningAlg.allowed()
    unsupported = Enum.uniq(Enum.reject(algs, &(&1 in supported)))

    cond do
      unsupported != [] ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{label} contains unsupported signing algorithms " <>
                "#{inspect(unsupported)}; supported values are #{inspect(supported)}."

      length(algs) != MapSet.size(MapSet.new(algs)) ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{label} must contain distinct signing algorithms; " <>
                "got #{inspect(algs)}."

      true ->
        :ok
    end
  end

  defp validate_signing_algorithm_list!(label, value) do
    raise ArgumentError,
          "AttestoPhoenix.Config: #{label} must be a non-empty list of supported signing " <>
            "algorithm names; got #{inspect(value)}."
  end

  defp validate_fapi_algorithm_list!(label, algs) do
    fapi_algs = Attesto.SigningAlg.fapi_algs()
    validate_fapi_algorithm_list!(label, algs, fapi_algs, "FAPI")
  end

  defp validate_fapi_algorithm_list!(label, algs, fapi_algs, profile) do
    outside_fapi = Enum.uniq(Enum.reject(algs, &(&1 in fapi_algs)))

    if outside_fapi != [] do
      raise ArgumentError,
            "AttestoPhoenix.Config: #{label} contains #{inspect(outside_fapi)}, which is outside " <>
              "the enforced #{profile} signing algorithm set #{inspect(fapi_algs)}. Narrow the list to " <>
              "that set, or set the corresponding :enforce_fapi_alg_policy option to false for " <>
              "an explicit non-FAPI policy."
    end

    :ok
  end

  # Boot-time conformance: every installed behaviour module must be loadable and
  # must export the required callbacks of the behaviour it is installed as.
  # `:request_object_policy` is a security knob; reject a wrong value at boot
  # rather than crashing later in `RequestObject.Policy.to_verify_opts/1` when a
  # PAR or /authorize request is verified. `apply_defaults/1` has already
  # replaced a `nil` with `%Attesto.RequestObject.Policy{}`.
  defp validate_request_object_policy!(%__MODULE__{request_object_policy: %Policy{} = policy} = config) do
    validate_request_object_booleans!(policy)
    validate_request_object_lifetimes!(policy)
    validate_request_object_enforcement!(policy.enforce_fapi_alg_policy)
    validate_request_object_algs!(policy)
    validate_request_object_jwks!(config, policy)

    :ok
  end

  defp validate_request_object_policy!(%__MODULE__{request_object_policy: other}) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :request_object_policy must be an " <>
            "%Attesto.RequestObject.Policy{} (e.g. " <>
            "Attesto.RequestObject.Policy.fapi_message_signing/0); got #{inspect(other)}."
  end

  defp validate_request_object_booleans!(policy) do
    Enum.each([:require_request_object, :require_nbf, :require_exp], fn key ->
      if !is_boolean(Map.fetch!(policy, key)) do
        raise ArgumentError,
              "AttestoPhoenix.Config: :request_object_policy.#{key} must be a boolean."
      end
    end)
  end

  defp validate_request_object_lifetimes!(policy) do
    Enum.each([:max_nbf_age_seconds, :max_lifetime_seconds], fn key ->
      case Map.fetch!(policy, key) do
        nil -> :ok
        value when is_integer(value) and value > 0 -> :ok
        _value -> request_object_lifetime_error!(key)
      end
    end)
  end

  defp request_object_lifetime_error!(key) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :request_object_policy.#{key} must be a positive integer or nil."
  end

  defp validate_request_object_enforcement!(enforcement) when enforcement in [nil, true, false], do: :ok

  defp validate_request_object_enforcement!(enforcement) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :request_object_policy.enforce_fapi_alg_policy must be nil " <>
            "or a boolean; got #{inspect(enforcement)}."
  end

  defp validate_request_object_algs!(%Policy{} = policy) do
    # Policy structs are ordinary maps at runtime, so retain a fail-closed
    # validation path for a hand-built `%Policy{accepted_algs: nil}` even when
    # the core type declaration describes only valid policies.
    policy
    |> Map.from_struct()
    |> Map.get(:accepted_algs)
    |> case do
      nil ->
        :ok

      accepted_algs ->
        validate_signing_algorithm_list!(":request_object_policy.accepted_algs", accepted_algs)

        if policy.enforce_fapi_alg_policy == true do
          validate_fapi_algorithm_list!(":request_object_policy.accepted_algs", accepted_algs)
        end
    end
  end

  # A required signed request object is unsatisfiable without trusted client
  # keys, so reject that configuration at boot.
  defp validate_request_object_jwks!(config, policy) do
    if Policy.require_request_object?(policy) and is_nil(client_jwks_fun(config)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: a :request_object_policy that requires a signed " <>
              "request object (e.g. Attesto.RequestObject.Policy.fapi_message_signing/0) " <>
              "needs a way to resolve a client's trusted JWKS to verify it. Add a " <>
              "`client_jwks: &MyApp.AuthZ.client_jwks/1` callback (or install a " <>
              ":client_store module implementing AttestoPhoenix.ClientStore.client_jwks/1), " <>
              "or relax the policy (Attesto.RequestObject.Policy.generic/0)."
    end
  end

  defp validate_behaviour_modules!(%__MODULE__{} = config) do
    Enum.each(@behaviour_modules, fn {store_key, behaviour} ->
      case Map.get(config, store_key) do
        nil -> :ok
        module -> validate_behaviour_module!(store_key, behaviour, module, config)
      end
    end)
  end

  defp validate_behaviour_module!(store_key, behaviour, module, _config) when is_atom(module) do
    case Code.ensure_loaded(module) do
      {:error, _reason} ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{inspect(store_key)} is set to #{inspect(module)}, " <>
                "which cannot be loaded. Set it to a module implementing " <>
                "#{inspect(behaviour)}."

      {:module, ^module} ->
        Enum.each(Map.fetch!(@behaviour_required, store_key), fn callback ->
          validate_behaviour_callback!(store_key, behaviour, module, callback)
        end)

        validate_scope_policy_exports!(store_key, behaviour, module)
    end
  end

  defp validate_behaviour_module!(store_key, behaviour, module, _config) do
    raise ArgumentError,
          "AttestoPhoenix.Config: #{inspect(store_key)} must be a module implementing " <>
            "#{inspect(behaviour)}; got #{inspect(module)}."
  end

  # A scope policy implements `authorize_scope/2`, `authorize_scope/3`, or
  # both, so neither arity can sit in the required table on its own.
  defp validate_scope_policy_exports!(:scope_policy, behaviour, module) do
    if !(function_exported?(module, :authorize_scope, 2) or function_exported?(module, :authorize_scope, 3)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :scope_policy module #{inspect(module)} " <>
              "does not export authorize_scope/2 or authorize_scope/3, required by #{inspect(behaviour)}."
    end
  end

  defp validate_scope_policy_exports!(_store_key, _behaviour, _module), do: :ok

  defp validate_behaviour_callback!(store_key, behaviour, module, {fun, arity}) do
    case function_exported?(module, fun, arity) do
      true ->
        :ok

      false ->
        raise ArgumentError,
              "AttestoPhoenix.Config: #{inspect(store_key)} module #{inspect(module)} " <>
                "does not export #{fun}/#{arity}, required by #{inspect(behaviour)}."
    end
  end

  # The store/callback each required key installs, so a missing-key error tells
  # the host exactly what to wire rather than just naming the key.
  defp required_key_hint(:issuer), do: "Set it to the https issuer URL (RFC 8414 §2), e.g. \"https://api.example\"."

  defp required_key_hint(:keystore), do: "Set it to a module implementing the Attesto.Keystore behaviour."

  defp required_key_hint(:repo), do: "Set it to your Ecto.Repo module."

  defp required_key_hint(_key), do: ""

  # A required capability is unresolved when neither the flat callback nor an
  # installed behaviour module provides it. Name BOTH install routes so the host
  # knows it can wire a flat callback OR install the owning behaviour module.
  defp required_capability_hint(capability) do
    {store_key, fun, arity} = Map.fetch!(@resolution, capability)
    behaviour = Map.fetch!(@behaviour_modules, store_key)

    "AttestoPhoenix.Config: the #{inspect(capability)} capability is required but " <>
      "unresolved. Provide it either as a flat callback " <>
      "(`#{capability}: &MyApp.AuthZ.#{fun}/#{arity}`) or by installing a " <>
      "`#{inspect(store_key)}` module implementing #{inspect(behaviour)} " <>
      "(which exports #{fun}/#{arity})."
  end

  # `:oauth_path_prefix` is always present (defaulted); it must be an absolute
  # path reference so it merges cleanly onto the issuer.
  defp validate_path!(key, value) do
    if not valid_endpoint_path?(value) do
      raise ArgumentError,
            "AttestoPhoenix.Config: #{inspect(key)} must be an absolute path beginning with " <>
              "exactly one \"/\", with no scheme, authority, query, fragment, backslash, " <>
              "control character, or invalid percent escape; got #{inspect(value)}"
    end
  end

  defp valid_endpoint_path?(value) when is_binary(value) and value != "" do
    String.starts_with?(value, "/") and
      not String.starts_with?(value, "//") and not String.contains?(value, "\\") and
      Attesto.Claims.no_terminal_controls?(value) and
      Attesto.URI.valid_percent_encoding?(value) and
      match?(
        {:ok,
         %URI{
           scheme: nil,
           authority: nil,
           userinfo: nil,
           host: nil,
           query: nil,
           fragment: nil,
           path: ^value
         }},
        URI.new(value)
      )
  end

  defp valid_endpoint_path?(_value), do: false

  # A per-endpoint override is optional (nil = derive from the prefix); when
  # set it must be an absolute path reference.
  defp validate_optional_path!(_key, nil), do: :ok
  defp validate_optional_path!(key, value), do: validate_path!(key, value)

  defp validate_credential_encryption!(%__MODULE__{} = config) do
    required = config.credential_encryption_required
    keystore = config.credential_encryption_keystore

    if not is_boolean(required) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :credential_encryption_required must be a boolean; got #{inspect(required)}."
    end

    if required and is_nil(keystore) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :credential_encryption_required is true, so :credential_encryption_keystore must be configured."
    end

    case keystore do
      nil ->
        :ok

      module when is_atom(module) ->
        case Code.ensure_loaded(module) do
          {:error, _reason} ->
            raise ArgumentError,
                  "AttestoPhoenix.Config: :credential_encryption_keystore #{inspect(module)} cannot be loaded."

          {:module, ^module} ->
            validate_behaviour_callback!(:credential_encryption_keystore, Attesto.Keystore, module, {:signing_pem, 0})

            validate_behaviour_callback!(
              :credential_encryption_keystore,
              Attesto.Keystore,
              module,
              {:verification_pems, 0}
            )

            _metadata = Attesto.CredentialEncryption.request_metadata(module, encryption_required: required)
            validate_credential_encryption_keystore_distinct!(config.keystore, module, :keystore)

            validate_credential_encryption_keystore_distinct!(
              config.access_token_keystore,
              module,
              :access_token_keystore
            )

            :ok
        end

      other ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :credential_encryption_keystore must be a module implementing Attesto.Keystore; " <>
                "got #{inspect(other)}."
    end
  end

  # The general :keystore signs ID tokens, JARM responses, logout tokens, signed
  # UserInfo, and signed introspection responses, which stay classical even when
  # post-quantum access tokens are enabled. External signers expose their public
  # signing JWK here; their sign/2 callback is never invoked.
  defp validate_general_keystore_classical!(%__MODULE__{keystore: keystore}) do
    cond do
      keystore == StaticAKP ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :keystore #{inspect(keystore)} signs with post-quantum ML-DSA keys; " <>
                "the general :keystore must stay classical — configure a post-quantum signer on :access_token_keystore instead"

      is_atom(keystore) and Attesto.Signer.external?(keystore) ->
        validate_external_general_keystore!(keystore)

      true ->
        :ok
    end
  end

  defp validate_external_general_keystore!(keystore) do
    case discover_external_signing_alg(keystore) do
      {:ok, alg} ->
        if Attesto.SigningAlg.post_quantum_alg?(alg) do
          raise ArgumentError,
                "AttestoPhoenix.Config: :keystore #{inspect(keystore)} signs with #{alg}; " <>
                  "the general :keystore must stay classical — configure a post-quantum signer on :access_token_keystore instead"
        else
          :ok
        end

      _other ->
        :ok
    end
  end

  # Mirror the core Attesto.Config invariant at the Phoenix configuration
  # boundary. This executes when each static or dynamically selected tenant
  # config is prepared, before endpoint work begins. External signers expose
  # their public signing JWK here; their sign/2 callback is never invoked.
  defp validate_post_quantum_access_token_policy!(%__MODULE__{post_quantum_signatures: true}), do: :ok

  defp validate_post_quantum_access_token_policy!(%__MODULE__{post_quantum_signatures: false} = config) do
    access_keystore = access_token_keystore(config)

    cond do
      access_keystore == StaticAKP ->
        raise ArgumentError,
              "AttestoPhoenix.Config: access-token keystore #{inspect(access_keystore)} signs with " <>
                "post-quantum ML-DSA keys and requires :post_quantum_signatures to be true"

      is_atom(access_keystore) and Attesto.Signer.external?(access_keystore) ->
        validate_external_post_quantum_signer!(access_keystore)

      true ->
        :ok
    end
  end

  defp validate_external_post_quantum_signer!(access_keystore) do
    case discover_external_signing_alg(access_keystore) do
      {:ok, alg} ->
        if Attesto.SigningAlg.post_quantum_alg?(alg) do
          raise ArgumentError,
                "AttestoPhoenix.Config: access-token keystore #{inspect(access_keystore)} signs with " <>
                  "#{alg} and requires :post_quantum_signatures to be true"
        end

      _other ->
        :ok
    end
  end

  defp discover_external_signing_alg(access_keystore) do
    jwk = Attesto.Signer.signing_jwk!(access_keystore)
    {:ok, Attesto.SigningAlg.for_jwk(access_keystore, jwk, signing?: true)}
  rescue
    _error -> :unknown
  catch
    _kind, _reason -> :unknown
  end

  defp validate_access_token_keystore!(nil), do: :ok

  defp validate_access_token_keystore!(module) when is_atom(module) do
    Attesto.Keystore.validate!(module)
  rescue
    error in ArgumentError ->
      reraise ArgumentError,
              [message: "AttestoPhoenix.Config: :access_token_keystore is invalid: #{Exception.message(error)}"],
              __STACKTRACE__
  end

  defp validate_access_token_keystore!(other) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :access_token_keystore must be a module implementing Attesto.Keystore or nil; " <>
            "got #{inspect(other)}."
  end

  defp validate_credential_encryption_keystore_distinct!(nil, _enc_keystore, _label), do: :ok

  defp validate_credential_encryption_keystore_distinct!(signing_keystore, enc_keystore, label) do
    if signing_keystore == enc_keystore do
      raise ArgumentError,
            "AttestoPhoenix.Config: :credential_encryption_keystore must be distinct from #{inspect(label)} (#{inspect(enc_keystore)})."
    end

    if not MapSet.disjoint?(keystore_kids(signing_keystore), keystore_kids(enc_keystore)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :credential_encryption_keystore must not share keys with #{inspect(label)}."
    end
  end

  defp keystore_kids(module) when is_atom(module) do
    pems =
      []
      |> prepend_exported(module, :signing_pem)
      |> concat_exported(module, :verification_pems)

    jwks =
      []
      |> prepend_exported(module, :signing_jwk)
      |> concat_exported(module, :verification_jwks)

    pem_kids = Enum.flat_map(pems, &safe_pem_kid/1)
    jwk_kids = Enum.flat_map(jwks, &safe_jwk_kid/1)
    MapSet.new(pem_kids ++ jwk_kids)
  end

  defp prepend_exported(list, module, fun) do
    if function_exported?(module, fun, 0) do
      case apply(module, fun, []) do
        nil -> list
        value -> [value | list]
      end
    else
      list
    end
  rescue
    _ -> list
  end

  defp concat_exported(list, module, fun) do
    if function_exported?(module, fun, 0) do
      case apply(module, fun, []) do
        values when is_list(values) -> values ++ list
        _ -> list
      end
    else
      list
    end
  rescue
    _ -> list
  end

  defp safe_pem_kid(pem) when is_binary(pem) and pem != "" do
    [Attesto.Key.kid(pem)]
  rescue
    _ -> []
  catch
    _, _ -> []
  end

  defp safe_pem_kid(_), do: []

  defp safe_jwk_kid(jwk) when is_struct(jwk, JOSE.JWK) or is_map(jwk) do
    case Attesto.Thumbprint.of_jwk(jwk) do
      {:ok, kid} -> [kid]
      _ -> []
    end
  rescue
    _ -> []
  end

  defp safe_jwk_kid(_), do: []

  defp validate_verifier_client_id!(nil), do: :ok

  defp validate_verifier_client_id!(client_id) when is_binary(client_id) and client_id != "", do: :ok

  defp validate_verifier_client_id!(client_id) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :verifier_client_id must be a non-empty string when configured; " <>
            "got #{inspect(client_id)}"
  end

  defp validate_verifier_client_id_scheme!(scheme) when scheme in [nil, "redirect_uri", "x509_san_dns", "x509_hash"],
    do: :ok

  defp validate_verifier_client_id_scheme!(scheme) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :verifier_client_id_scheme must be nil, \"redirect_uri\", or " <>
            "\"x509_san_dns\" or \"x509_hash\"; got #{inspect(scheme)}"
  end

  defp validate_verifier_x5c!(nil), do: :ok

  defp validate_verifier_x5c!(x5c) when is_list(x5c) do
    if Enum.all?(x5c, &(is_binary(&1) and &1 != "")) do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :verifier_x5c must be a list of non-empty DER binaries; " <>
              "got #{inspect(x5c)}"
    end
  end

  defp validate_verifier_x5c!(x5c) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :verifier_x5c must be a list of non-empty DER binaries; " <>
            "got #{inspect(x5c)}"
  end

  defp validate_verifier_trust!(config) do
    anchors = Callback.config_callback(config, :verifier_trusted_certificates)
    trust = Callback.config_callback(config, :verifier_issuer_trust)

    if not is_nil(anchors) and not is_nil(trust) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :verifier_trusted_certificates and :verifier_issuer_trust are mutually exclusive"
    end

    validate_verifier_anchors!(anchors)
    validate_verifier_issuer_trust!(trust)

    if not is_boolean(Callback.config_callback(config, :verifier_haip)) do
      raise ArgumentError, "AttestoPhoenix.Config: :verifier_haip must be a boolean"
    end
  end

  defp validate_verifier_anchors!(nil), do: :ok

  defp validate_verifier_anchors!(anchors) do
    if not Attesto.X509.valid_trust_anchors?(anchors) or not Enum.all?(anchors, &der_certificate?/1) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :verifier_trusted_certificates must be a non-empty list of DER certificates"
    end
  end

  # Decode configuration at boot, without deciding certificate trust here.
  # Path, validity, issuer binding, and purpose checks belong to Attesto.X509.
  defp der_certificate?(der) do
    _certificate = :public_key.pkix_decode_cert(der, :plain)
    true
  rescue
    _error -> false
  end

  defp validate_verifier_issuer_trust!(nil), do: :ok
  defp validate_verifier_issuer_trust!({:issuer_jwks, keys}) when is_map(keys) or is_list(keys), do: :ok

  defp validate_verifier_issuer_trust!({:resolve_issuer, callback}) when not is_nil(callback),
    do: validate_configured_callback!(:verifier_issuer_trust, callback, 1)

  defp validate_verifier_issuer_trust!(_trust) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :verifier_issuer_trust must be {:issuer_jwks, keys} or {:resolve_issuer, callback}"
  end

  defp validate_verifier_dns!(dns) when is_binary(dns) or is_nil(dns), do: :ok

  defp validate_verifier_dns!(dns) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :verifier_dns must be a string when configured; " <>
            "got #{inspect(dns)}"
  end

  defp validate_verifier_dc_api!(config) do
    origin = config.verifier_dc_api_origin

    if (not is_nil(origin) and not valid_dc_api_origin?(origin)) or
         (config.presentation_response_mode == "dc_api.jwt" and is_nil(origin)) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :verifier_dc_api_origin must be a serialized HTTPS origin " <>
              "without credentials, path, query, fragment, or explicit default port; required for dc_api.jwt"
    end
  end

  defp valid_dc_api_origin?(origin) when is_binary(origin) do
    # Core's origin validator also permits native platform URIs. This Phoenix
    # integration serves browser pages, so it requires an HTTPS web origin.
    String.starts_with?(origin, "https://") and Origin.valid?(origin)
  end

  defp valid_dc_api_origin?(_origin), do: false

  defp validate_verifier_accepted_algs!(nil), do: :ok

  defp validate_verifier_accepted_algs!(algs) do
    if not (is_list(algs) and Enum.all?(algs, &(&1 in ["ES256", "ES384", "ES512"])) and
              Enum.uniq(algs) == algs) do
      raise ArgumentError,
            "AttestoPhoenix.Config: :verifier_accepted_algs must be a list of distinct ES256, ES384, or ES512 values"
    end
  end

  defp validate_presentation_response_mode!(mode) when mode in ["direct_post", "direct_post.jwt", "dc_api.jwt"], do: :ok

  defp validate_presentation_response_mode!(mode) do
    raise ArgumentError,
          "AttestoPhoenix.Config: :presentation_response_mode must be \"direct_post\" or " <>
            "\"direct_post.jwt\" or \"dc_api.jwt\"; got #{inspect(mode)}"
  end
end

defimpl Inspect, for: AttestoPhoenix.Config do
  import Inspect.Algebra

  def inspect(config, opts) do
    fields = Map.from_struct(config)
    session_management = fields |> Map.get(:session_management, []) |> redact_session_management()

    concat([
      "#AttestoPhoenix.Config<session_management: ",
      to_doc(session_management, opts),
      ", fields: ",
      fields |> Map.delete(:session_management) |> to_doc(opts),
      ">"
    ])
  end

  defp redact_session_management(options) when is_list(options) do
    if Keyword.has_key?(options, :browser_state_secret) do
      Keyword.put(options, :browser_state_secret, "[REDACTED]")
    else
      options
    end
  end

  defp redact_session_management(%{} = options) do
    options
    |> maybe_redact(:browser_state_secret)
    |> maybe_redact("browser_state_secret")
  end

  defp redact_session_management(other), do: other

  defp maybe_redact(map, key) do
    if Map.has_key?(map, key), do: Map.put(map, key, "[REDACTED]"), else: map
  end
end
