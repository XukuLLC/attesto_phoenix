defmodule AttestoPhoenix.AuthorizationServer.Token do
  @moduledoc """
  Token-endpoint grant processing (RFC 6749 §3.2), as conn-free core.

  This is the single place that turns an authenticated client and a parsed
  token request into either an RFC 6749 §5.1 response body or an
  `AttestoPhoenix.OAuthError`, together with the list of audit events the
  exchange produced. It owns every grant-state and claim-level decision the
  token endpoint takes:

    * the grant dispatch (RFC 6749 §4) across `authorization_code`,
      `refresh_token`, `client_credentials`, and OAuth token exchange
      (RFC 8693);
    * authorization-code redemption and code-reuse family revocation
      (OAuth 2.0 Security BCP §4.13), via `Attesto.AuthorizationCode`;
    * refresh-token rotation and the initial offline-access refresh-token
      issuance gate (RFC 6749 §6 / OIDC Core §11), via `Attesto.RefreshToken`;
    * ID-Token minting with `at_hash`/`c_hash`/`nonce`/`auth_time`
      (OIDC Core §3.1.3.3 / §3.3.2.11), via `Attesto.IDToken`;
    * UserInfo / claims-parameter extra claims (OIDC Core §5.4 / §5.5);
    * scope resolution (RFC 6749 §3.3) and access-token claim assembly, via
      `Attesto.Token`.

  ## North star

  `AttestoPhoenix.Controller.TokenController` parses the request off the
  `Plug.Conn`, authenticates the client (RFC 6749 §2.3), lifts the conn facts
  into a `%Request{}` of plain data, and calls `issue/2`. This module reads only
  data, never touches a conn, and never emits an event: it returns the events as
  data and the controller emits them. Policy is carried on the
  `%AttestoPhoenix.Config{}` the caller passes in (host callbacks, stores, TTLs);
  nothing is hardcoded here.

  ## Return value

  `{:ok, response_map, events}` on success, where `response_map` is the
  RFC 6749 §5.1 body (atom keys) and `events` is a list of
  `%AttestoPhoenix.Event{}` the caller emits. `{:error, %OAuthError{}, events}`
  on failure, where `events` carries the RFC 6749 §5.2 `:token_denied` audit
  event (this module emits no event itself).

  Failures that are a server/config fault rather than a client error (a mint
  failure, a refresh-issuance failure) are surfaced as RFC 6749 §5.2
  `invalid_request` without leaking detail; the underlying reason is logged.
  """

  alias Attesto.{
    AuthorizationCode,
    DeviceCode,
    IdentityAssertion,
    IDToken,
    JWS,
    MapParams,
    RefreshToken,
    ResourceIndicator
  }

  alias Attesto.DeviceCode.Grant
  alias AttestoPhoenix.AuthorizationCodePrivateContext, as: PrivateContext
  alias AttestoPhoenix.AuthorizationServer.Continuation
  alias AttestoPhoenix.AuthorizationServer.JwtBearer
  alias AttestoPhoenix.AuthorizationServer.RequestPolicy
  alias AttestoPhoenix.AuthorizationServer.ScopeAuthorization
  alias AttestoPhoenix.AuthorizationServer.SenderConstraint
  alias AttestoPhoenix.AuthorizationServer.SubjectIdentifier
  alias AttestoPhoenix.AuthorizationServer.Token.Request

  alias AttestoPhoenix.{
    Callback,
    ClientIdMetadata,
    Config,
    Event,
    LogMetadata,
    OAuthError,
    ProtectedResource,
    ResourceAudiencePolicy
  }

  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient

  require Logger

  # RFC 6749 §5.2 error codes, held as the atoms `OAuthError.new/3` requires so
  # there is no string round-trip that could raise before the atom exists.
  @error_invalid_request :invalid_request
  @error_unauthorized_client :unauthorized_client
  @error_invalid_client :invalid_client
  @error_invalid_grant :invalid_grant
  @error_invalid_scope :invalid_scope
  @error_unsupported_grant_type :unsupported_grant_type

  # RFC 8707 §2.1: the error code for a `resource` indicator the server cannot
  # honour (syntactically invalid, or more than one distinct value for a single
  # access token).
  @error_invalid_target :invalid_target

  # RFC 8693 token exchange & RFC 10092 identity chaining.
  @grant_token_exchange "urn:ietf:params:oauth:grant-type:token-exchange"
  @subject_token_type_access_token "urn:ietf:params:oauth:token-type:access_token"
  @issued_token_type_jwt "urn:ietf:params:oauth:token-type:jwt"
  @issued_token_type_id_jag "urn:ietf:params:oauth:token-type:id-jag"

  # The JWT-bearer grant type used for ID-JAG redemption (RFC 7523 §4 and
  # draft-ietf-oauth-identity-assertion-authz-grant-06 §4.4).
  @grant_jwt_bearer "urn:ietf:params:oauth:grant-type:jwt-bearer"

  # RFC 8628 §3.4: the device authorization grant token request.
  @grant_device_code "urn:ietf:params:oauth:grant-type:device_code"

  # OID4VCI §6.1: the pre-authorized code grant token request.
  @grant_pre_authorized_code "urn:ietf:params:oauth:grant-type:pre-authorized_code"

  # OpenID Connect CIBA Core 1.0 §10.1: the CIBA grant token request.
  @grant_ciba "urn:openid:params:grant-type:ciba"

  # Library-owned refresh-context provenance. This is persisted inside the
  # refresh token's opaque claims map so it survives store round-trips without
  # becoming an access-token claim or requiring store/schema changes.
  @refresh_grant_type_claim "attesto_phoenix.authorization_grant_type"
  @refresh_grant_family_claim "attesto_phoenix.authorization_grant_family_id"
  @refresh_session_id_claim "attesto_phoenix.session_id"
  @refresh_reuse_detected_key {__MODULE__, :refresh_reuse_detected}

  @doc false
  # The refresh-context claim that carries the host session identifier. Public
  # so `AttestoPhoenix.Revocation` selects refresh families by session with
  # the key this module writes.
  @spec refresh_session_id_claim() :: String.t()
  def refresh_session_id_claim, do: @refresh_session_id_claim
  @credential_details_ids_claim "attesto_phoenix.credential_authorization_details_ids"
  @credential_scope_bindings_claim "attesto_phoenix.credential_scope_bindings"

  # RFC 8628 §3.5: the polling errors that MUST be rendered with their own error
  # codes (NOT collapsed to invalid_grant) — clients depend on distinguishing
  # authorization_pending / slow_down from a terminal failure.
  @error_authorization_pending :authorization_pending
  @error_slow_down :slow_down
  @error_expired_token :expired_token
  @error_access_denied :access_denied

  # Require a registered confidential client for these grants. With
  # `client_credentials`, the client proves its own identity as the principal
  # (RFC 6749 §4.4). In token exchange, authenticate the client so that
  # possession of the input token alone cannot yield a new token
  # (RFC 8693 §§2.1 and 4). In CIBA, authenticate the same confidential client
  # that initiated the backchannel request before returning its tokens
  # (CIBA Core §§7.1 and 10.1 and FAPI-CIBA Draft 04 §4.1.1).
  @confidential_only_grants ["client_credentials", @grant_token_exchange, @grant_ciba]

  # Grants that mint a token with no per-request approval by a resource owner
  # and no other per-client registration. A client may use one only when its
  # `:client_grant_types` list names it. CIBA is absent because the backchannel
  # endpoint already refuses a client without a `:client_ciba_registration`.
  @explicit_registration_grants ["client_credentials", @grant_token_exchange, @grant_jwt_bearer]

  # OIDC Core §3.1.2.1 / §11: the scope values that trigger ID-Token issuance
  # and initial refresh-token issuance respectively.
  @openid_scope "openid"
  @offline_access_scope "offline_access"

  @typedoc "The RFC 6749 §5.1 token response body (atom keys)."
  @type response :: %{required(atom()) => term()}

  @doc """
  Process a token request, returning the response (or error) and the audit
  events the exchange produced.

  `config` is the validated `%AttestoPhoenix.Config{}` (also carried on the
  `request` for the conn-free helpers); `request` is the
  `AttestoPhoenix.AuthorizationServer.Token.Request` the controller built from
  the request and the conn facts. See the module docs for the return shape.
  This module emits no event itself: the caller emits the returned `events`.

  Direct callers sit at the same trusted post-authentication boundary as the
  controller. They MUST set `request_client_id` only to the identifier proven
  by client authentication; this function deliberately does not reauthenticate
  an already-constructed request. Legacy direct requests that omit the field
  resolve the configured client identifier once for compatibility.
  """
  @spec issue(Config.t(), Request.t()) ::
          {:ok, response(), [Event.t()]} | {:error, OAuthError.t(), [Event.t()]}
  def issue(%Config{} = config, %Request{} = request) do
    request = %{request | config: config}
    Config.with_request_config(config, fn -> do_issue(request) end)
  end

  defp do_issue(%Request{} = request) do
    # The controller supplies the exact identifier authenticated at the edge.
    # Preserve compatibility for direct callers that predate that field's
    # authoritative semantics by resolving the host callback once, up front.
    # Every downstream grant, token, ID Token, refresh binding, and event then
    # reads this immutable snapshot instead of re-invoking mutable host policy.
    request = snapshot_client_id(request)

    case run(request) do
      {:ok, response, events} ->
        {:ok, response, events}

      {:error, %OAuthError{} = err, events} when is_list(events) ->
        {:error, err, events ++ [denied_event(request, err)]}

      {:error, %OAuthError{} = err} ->
        {:error, err, [denied_event(request, err)]}
    end
  end

  defp run(%Request{} = request) do
    with :ok <- require_supported_grant_type(request),
         :ok <- require_attestation_instance_key(request),
         :ok <- require_grant_client_authentication(request),
         :ok <- require_registered_grant_type(request),
         :ok <- require_pairwise_allowed_grant(request) do
      dispatch(request)
    end
  end

  defp require_pairwise_allowed_grant(%Request{config: config, client: client, grant_type: grant_type}) do
    if grant_type not in SubjectIdentifier.pairwise_allowed_grant_types() and
         SubjectIdentifier.subject_type(config, host_client(client)) == "pairwise" do
      {:error,
       error(@error_unauthorized_client, "pairwise clients are not authorized for this grant type",
         reason: :pairwise_grant_not_allowed
       )}
    else
      :ok
    end
  end

  defp require_attestation_instance_key(%Request{client_auth_method: :attest_jwt_client_auth, attestation_jkt: jkt}) do
    if Attesto.Thumbprint.valid?(jkt),
      do: :ok,
      else:
        {:error,
         error(@error_invalid_client, "verified Client Instance Key is required", reason: :client_attestation_invalid)}
  end

  defp require_attestation_instance_key(%Request{}), do: :ok

  # Require client authentication by default. Authenticated CIMD clients use
  # `private_key_jwt` (RFC 7523 §3.2). Allow public clients only with
  # `public_clients: :allow`. That option permits an unauthenticated client to
  # redeem a bearer ID-JAG, departing from ID-JAG draft -06 §4.4, which requires
  # client authentication or a sender-constrained ID-JAG.
  defp require_grant_client_authentication(%Request{grant_type: @grant_jwt_bearer} = request) do
    case request do
      %Request{client_auth_method: :none, config: config} ->
        if Keyword.get(Config.jwt_bearer(config), :public_clients) == :allow,
          do: :ok,
          else:
            {:error,
             error(@error_invalid_client, "client authentication is required", reason: :confidential_client_required)}

      %Request{client: %CIMDClient{}, client_auth_method: method} when method != :private_key_jwt ->
        {:error,
         error(@error_invalid_client, "private_key_jwt client authentication is required",
           reason: :confidential_client_required
         )}

      %Request{} ->
        :ok
    end
  end

  # Return `invalid_client` to CIMD clients or public clients requesting a
  # confidential-only grant (RFC 6749 §5.2). Apply this check even when no
  # per-client `:client_grant_types` policy is configured.
  defp require_grant_client_authentication(%Request{grant_type: grant_type, client: %CIMDClient{}})
       when grant_type in @confidential_only_grants do
    {:error,
     error(@error_invalid_client, "#{grant_type} requires a registered confidential client",
       reason: :confidential_client_required
     )}
  end

  defp require_grant_client_authentication(%Request{grant_type: grant_type, client_auth_method: :none})
       when grant_type in @confidential_only_grants do
    {:error,
     error(@error_invalid_client, "#{grant_type} requires a confidential client", reason: :confidential_client_required)}
  end

  defp require_grant_client_authentication(%Request{}), do: :ok

  # RFC 8414 §2 / RFC 6749 §5.2: the server gates the token endpoint on the grant
  # types it advertises (`AttestoPhoenix.Config.grant_types_supported/1`). A host
  # that narrows `:grant_types_supported` (e.g. to disable token exchange) has the
  # narrowing ENFORCED here, not merely reflected in discovery - an un-advertised
  # grant is rejected before any per-client check or dispatch. This is the global
  # backstop; `require_registered_grant_type/1` is the per-client restriction.
  defp require_supported_grant_type(%Request{config: config, grant_type: grant_type}) do
    if grant_type in Config.grant_types_supported(config) do
      :ok
    else
      {:error,
       error(@error_unsupported_grant_type, unsupported_grant_type_description(grant_type),
         reason: :unsupported_grant_type
       )}
    end
  end

  # RFC 6749 §4: a client may be registered for only a subset of grant types.
  # When the host supplies `:client_grant_types`, a grant the client is not
  # registered for is rejected (RFC 6749 §5.2 unsupported_grant_type). With no
  # list (callback unset, or `nil` for this client) the grants in
  # `@explicit_registration_grants` are refused and the others are allowed.
  defp require_registered_grant_type(%Request{} = request) do
    %{config: config, client: client, grant_type: grant_type} = request

    case client_grant_types(config, client) do
      grant_types when is_list(grant_types) ->
        require_valid_client_grant_types!(grant_types)

        if grant_type in grant_types do
          :ok
        else
          {:error,
           error(@error_unsupported_grant_type, unsupported_grant_type_description(grant_type),
             reason: :client_grant_type_not_allowed
           )}
        end

      nil when grant_type in @explicit_registration_grants ->
        {:error,
         error(@error_unsupported_grant_type, unsupported_grant_type_description(grant_type),
           reason: :client_grant_types_not_configured
         )}

      nil ->
        :ok

      _invalid ->
        raise ArgumentError,
              "AttestoPhoenix.Config: :client_grant_types callback must return nil or a list of strings"
    end
  end

  defp client_grant_types(_config, %CIMDClient{metadata: metadata}) do
    Map.get(metadata, "grant_types", ["authorization_code"])
  end

  defp client_grant_types(config, client) do
    Callback.invoke(Config.client_grant_types_fun(config), [host_client(client)], nil)
  end

  defp require_valid_client_grant_types!(grant_types) do
    if Enum.all?(grant_types, &(is_binary(&1) and &1 != "")) do
      :ok
    else
      raise ArgumentError,
            "AttestoPhoenix.Config: :client_grant_types callback must return nil or a list of non-empty strings"
    end
  end

  # ── Grant dispatch (RFC 6749 §4) ─────────────────────────────────────────

  # RFC 6749 §4.1.3 + RFC 7636: authorization-code grant. Public clients must
  # present PKCE; confidential clients do too by default, unless the host has
  # explicitly relaxed `:require_pkce` for Basic-profile compatibility.
  defp dispatch(%Request{grant_type: "authorization_code"} = request) do
    %{config: config, client: client, params: params} = request

    with {:ok, code} <- require_param(params, "code"),
         {:ok, verifier} <- fetch_code_verifier(config, client, params),
         {:ok, redirect_uri} <- require_param(params, "redirect_uri"),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         :ok <- commit_claim_for_presented_grant(request, :code, code, pending_claim),
         :ok <- require_stored_pkce_challenge(request, code),
         {:ok, grant} <-
           redeem_code(
             request,
             code,
             verifier,
             redirect_uri,
             SenderConstraint.binding_jkt(binding)
           ),
         {:ok, grant, private_context} <- take_private_context(config, grant),
         {:ok, audience} <- resolve_code_resource(grant, params),
         {:ok, scope} <- authorize_scope(config, client, grant.scope, audience),
         :ok <- require_granted_scope_within_ceiling(scope, grant.scope) do
      complete_authorization_code(
        request,
        code,
        grant,
        private_context,
        scope,
        audience,
        token_type,
        binding
      )
    end
  end

  # RFC 6749 §6 + §10.4: refresh-token rotation with reuse detection.
  defp dispatch(%Request{grant_type: "refresh_token"} = request) do
    %{params: params} = request

    with {:ok, presented} <- require_param(params, "refresh_token"),
         requested = parse_requested_scope(params),
         {:ok, requested_credentials} <- requested_credential_configurations(params),
         :ok <- validate_refresh_credential_request(request, presented, requested, requested_credentials),
         {:ok, resource} <- refresh_requested_resource(params),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         :ok <- commit_claim_for_presented_grant(request, :refresh, presented, pending_claim) do
      complete_refresh(request, presented, fn ->
        finish_refresh(request, presented, {requested, requested_credentials, resource}, token_type, binding)
      end)
    end
  end

  # RFC 6749 §4.4: client-credentials grant. No resource owner is involved, so
  # no refresh token is issued (RFC 6749 §4.4.3).
  defp dispatch(%Request{grant_type: "client_credentials"} = request) do
    %{config: config, client: client, params: params} = request
    requested_scope = parse_requested_scope(params)

    with {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         subject = token_client_id(request),
         {:ok, audience} <- request_resource_audience(config, client, params),
         {:ok, scope} <- authorize_scope(config, client, requested_scope, audience),
         :ok <- require_granted_scope_within_request(scope, requested_scope),
         :ok <- SenderConstraint.commit_replay_claim(config, pending_claim),
         {:ok, response} <-
           mint(request, subject, scope, token_type, binding, %{}, audience_opts(audience)) do
      {:ok, response, [token_issued_event(request, nil, scope, "client_credentials", token_type, binding)]}
    end
  end

  # RFC 8628 §3.4 / §3.5: device authorization grant. The device polls with its
  # `device_code`; the store's polling state machine returns the user's decision
  # (or the §3.5 pending/slow_down/expired/denied signals, mapped to their exact
  # error codes by `device_grant_error/1`). On approval the bound subject/scope/
  # resource/acr+auth_time mint a token exactly as the authorization-code grant
  # does; a refresh token follows the host `:issue_refresh_token?` gate.
  defp dispatch(%Request{grant_type: @grant_device_code} = request) do
    %{params: params} = request

    with {:ok, device_code} <- require_param(params, "device_code"),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         {:ok, prepared} <-
           prepare_polling_grant_refresh(request, :device_code, device_code, {token_type, binding}, pending_claim) do
      with_preissued_refresh(prepared, device_grant_error(:invalid_grant), fn ->
        finish_device_code(request, device_code, {token_type, binding}, pending_claim, prepared)
      end)
    end
  end

  # OID4VCI §6.1: redeem the offer's pre-authorized code and mint the access
  # token that protects the credential endpoint. This grant is intentionally
  # available to public clients; the code itself is the wallet's grant
  # credential. The offer's credential configuration IDs ride in the access
  # token so the credential endpoint can enforce entitlement.
  defp dispatch(%Request{grant_type: @grant_pre_authorized_code} = request) do
    %{config: config, client: client, params: params} = request

    with {:ok, code} <- require_param(params, "pre-authorized_code"),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         redemption = redeem_pre_authorized_code(request, code, params),
         {:ok, grant} <- redemption,
         :ok <- SenderConstraint.commit_replay_claim(config, pending_claim),
         {:ok, scope} <- authorize_scope(config, client, Enum.join(grant.authorized_scopes, " "), []),
         :ok <- require_granted_scope_within_ceiling(scope, grant.authorized_scopes),
         {:ok, response} <-
           mint(
             request,
             grant.subject,
             scope,
             token_type,
             binding,
             %{"credential_configuration_ids" => grant.credential_configuration_ids},
             []
           ) do
      issued = token_issued_event(request, grant.subject, scope, "pre-authorized_code", token_type, binding)
      {:ok, response, [issued]}
    end
  end

  # OpenID Connect CIBA Core 1.0 §10.1/§11: the CIBA grant token request. The
  # client polls (or is pinged, then polls) with its `auth_req_id`; the store's
  # state machine returns the user's decision (or the §11 pending/slow_down/
  # expired/denied signals, mapped to their exact error codes by
  # `ciba_grant_error/1`). On approval the bound subject/scope/resource and the
  # authentication context (`acr`/`auth_time`) mint a token exactly as the
  # device grant does, PLUS an ID Token (§10.1: the CIBA token response always
  # carries one - the scope always includes `openid`); a refresh token follows
  # the host `:issue_refresh_token?` gate.
  defp dispatch(%Request{grant_type: @grant_ciba} = request) do
    %{params: params} = request

    with {:ok, auth_req_id} <- require_param(params, "auth_req_id"),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         {:ok, prepared} <-
           prepare_polling_grant_refresh(request, :ciba, auth_req_id, {token_type, binding}, pending_claim) do
      with_preissued_refresh(prepared, ciba_grant_error(:invalid_grant), fn ->
        finish_ciba(request, auth_req_id, {token_type, binding}, pending_claim, prepared)
      end)
    end
  end

  # RFC 8693: exchange a valid Attesto access token for a new, host-authorized
  # access token. The exchanged token MUST NOT carry authority the subject token
  # lacks (§2.1), so a requested scope beyond the subject token's scope is
  # rejected BEFORE the host `:authorize_scope` policy runs - token exchange can
  # only preserve or narrow scope, never broaden it. When no `scope` is requested
  # the subject token's existing scope is carried forward. `:authorize_scope` may
  # then narrow further (client policy), but cannot re-widen past the subject's.
  defp dispatch(%Request{grant_type: @grant_token_exchange, config: config, params: params} = request) do
    case Map.get(params, "requested_token_type") do
      @subject_token_type_access_token ->
        dispatch_access_token_exchange(request)

      nil ->
        if identity_chaining_target_request?(config, params) do
          dispatch_identity_chaining(request, default_identity_chaining_type(config))
        else
          dispatch_access_token_exchange(request)
        end

      requested_type ->
        dispatch_identity_chaining(request, requested_type)
    end
  end

  # The client submits an ID-JAG signed by a trusted IdP in `assertion`
  # (RFC 7523 §4 and ID-JAG draft -06 §4.4). Verify the signature and claims,
  # bind the assertion to the request client, and apply local scope policy
  # within the signed ceiling before resolving the local subject
  # (ID-JAG draft -06 §4.4.1).
  defp dispatch(%Request{grant_type: @grant_jwt_bearer} = request) do
    %{config: config, client: client, params: params} = request

    with {:ok, %{scope_ceiling: ceiling, claims: claims} = prepared} <- jwt_bearer_authorize(request),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         :ok <- require_jwt_bearer_cnf(claims, binding),
         {:ok, audience} <- jwt_bearer_resource_audience(config, client, params, claims),
         requested = jwt_bearer_requested_scope(params, ceiling),
         :ok <- require_scope_within_ceiling(requested, ceiling),
         {:ok, scope} <- authorize_scope(config, client, requested, audience),
         :ok <- require_scope_within_ceiling(scope, ceiling),
         :ok <- require_granted_scope_within_request(scope, requested),
         {:ok, subject} <- resolve_jwt_bearer_subject(config, prepared),
         {:ok, principal} <- build_jwt_bearer_principal(config, client, subject, scope),
         :ok <- SenderConstraint.commit_replay_claim(config, pending_claim),
         :ok <- commit_jwt_bearer_replay(config, prepared.replay_claim),
         details = jwt_bearer_authorization_details(config, claims),
         extra_claims = if(details == [], do: %{}, else: %{"authorization_details" => details}),
         {:ok, response} <-
           mint_principal(request, principal, token_type, binding, extra_claims, audience_opts(audience)) do
      # Issue no refresh token (ID-JAG draft -06 §4.4.4). Require a fresh
      # ID-JAG for each new exchange so the IdP can stop issuing assertions
      # when it deprovisions the user or revokes the entitlement. A refresh
      # token could let the client keep minting access tokens after that change.
      response = if details == [], do: response, else: Map.put(response, :authorization_details, details)
      {:ok, response, [token_issued_event(request, subject, scope, @grant_jwt_bearer, token_type, binding)]}
    end
  end

  # RFC 6749 §5.2.
  defp dispatch(%Request{grant_type: grant_type}) do
    {:error,
     error(@error_unsupported_grant_type, unsupported_grant_type_description(grant_type),
       reason: :unsupported_grant_type
     )}
  end

  # The request's grant_type is echoed only when it is printable ASCII within
  # the RFC 6749 §5.2 error_description charset. Anything else, a line break
  # included, would forge lines in the denial log and fall outside that charset.
  defp unsupported_grant_type_description(grant_type) do
    if is_binary(grant_type) and Regex.match?(~r/\A[\x21\x23-\x5B\x5D-\x7E]{1,256}\z/, grant_type),
      do: "unsupported grant_type: #{grant_type}",
      else: "unsupported grant_type"
  end

  defp finish_device_code(request, device_code, {token_type, binding} = sender, pending_claim, prepared) do
    %{config: config} = request
    redemption = redeem_device_code(request, device_code, SenderConstraint.binding_jkt(binding))

    with :ok <- commit_claim_for_polling_grant(config, redemption, pending_claim),
         {:ok, grant} <- redemption,
         {:ok, audience, scope} <-
           resolve_polling_grant_authorization(request, grant, prepared, device_grant_error(:invalid_grant)),
         {:ok, response} <-
           mint(
             request,
             grant.subject,
             scope,
             token_type,
             binding,
             %{},
             # RFC 8707 aud from the bound resource set; RFC 9470 acr/auth_time
             # the verification page recorded onto the approved code.
             audience_opts(audience) ++ auth_context_opts(Callback.map_value(grant, :claims))
           ) do
      issued = token_issued_event(request, grant.subject, scope, "device_code", token_type, binding)

      complete_polling_grant_refresh(
        request,
        grant,
        scope,
        sender,
        response,
        [issued],
        "device_code",
        prepared
      )
    end
  end

  defp finish_ciba(request, auth_req_id, {token_type, binding} = sender, pending_claim, prepared) do
    %{config: config} = request
    redemption = redeem_ciba(request, auth_req_id, SenderConstraint.binding_jkt(binding))

    with :ok <- commit_claim_for_polling_grant(config, redemption, pending_claim),
         {:ok, grant} <- redemption,
         {:ok, audience, scope} <-
           resolve_polling_grant_authorization(request, grant, prepared, ciba_grant_error(:invalid_grant)),
         {:ok, response} <-
           mint(
             request,
             grant.subject,
             scope,
             token_type,
             binding,
             %{},
             # RFC 8707 aud from the bound resource set; RFC 9470 acr/auth_time
             # the CIBA approval recorded (on the Grant struct, not in claims).
             audience_opts(audience) ++ ciba_auth_context_opts(grant)
           ),
         # CIBA Core §10.1: the token response carries an ID Token (no nonce -
         # CIBA has none - and no c_hash - there is no authorization code).
         {:ok, response} <- maybe_mint_ciba_id_token(request, grant, scope, response) do
      issued = token_issued_event(request, grant.subject, scope, "ciba", token_type, binding)
      # RFC 9470: fold the Grant's struct-level acr/auth_time into its `claims`
      # so the shared refresh-issuance path (which reads them from `claims`)
      # seeds the refresh family with the real authentication event. RFC 8707
      # §2.2: the refresh family keeps the full approved resource set, as on
      # the device grant; a token-request subset audiences only this token.
      complete_polling_grant_refresh(
        request,
        ciba_refresh_grant(grant),
        scope,
        sender,
        response,
        [issued],
        "ciba",
        prepared
      )
    end
  end

  defp dispatch_access_token_exchange(%Request{config: config, client: client, params: params} = request) do
    with {:ok, subject_token} <- require_param(params, "subject_token"),
         :ok <- require_subject_token_type(params),
         {:ok, binding, token_type, pending_claim} <- resolve_sender_constraint(request),
         {:ok, claims} <- verify_subject_token(config, subject_token, binding),
         :ok <- SenderConstraint.commit_replay_claim(config, pending_claim),
         requested = requested_exchange_scope(params, claims),
         :ok <- require_scope_within_subject_token(requested, claims),
         {:ok, audience} <- exchange_resource_audience(config, client, params, claims),
         {:ok, scope} <- authorize_scope(config, client, requested, audience),
         :ok <- require_scope_within_subject_token(scope, claims),
         :ok <- require_granted_scope_within_request(scope, requested),
         {:ok, response} <- mint_exchanged_token(request, claims, scope, token_type, binding, audience) do
      response = Map.put(response, :issued_token_type, @subject_token_type_access_token)
      issued = token_issued_event(request, Map.get(claims, "sub"), scope, "token_exchange", token_type, binding)
      {:ok, response, [issued]}
    else
      {:error, %OAuthError{} = err} ->
        {:error, err}

      {:error, :revoked} ->
        {:error, error(@error_invalid_grant, "subject token is invalid", reason: :subject_token_revoked)}

      {:error, _reason} ->
        {:error, error(@error_invalid_grant, "subject token is invalid", reason: :subject_token_invalid)}
    end
  end

  defp dispatch_identity_chaining(%Request{config: config, client: client, params: params} = request, requested_type) do
    with :ok <- require_identity_chaining_requested_type(config, requested_type),
         {:ok, subject_token} <- require_param(params, "subject_token"),
         :ok <- require_subject_token_type(params),
         {:ok, binding, _token_type, pending_claim} <- resolve_sender_constraint(request),
         {:ok, claims} <- verify_subject_token(config, subject_token, binding),
         :ok <- require_chainable_binding(claims),
         {:ok, sub} <- require_subject_claim(claims),
         {:ok, {target_as, resource_claim}} <- resolve_identity_chaining_target(config, client, params, claims),
         requested = requested_exchange_scope(params, claims),
         :ok <- require_scope_within_subject_token(requested, claims),
         {:ok, scope} <- authorize_scope(config, client, requested, [target_as]),
         :ok <- require_scope_within_subject_token(scope, claims),
         :ok <- require_granted_scope_within_request(scope, requested),
         :ok <- SenderConstraint.commit_replay_claim(config, pending_claim),
         {:ok, response} <-
           mint_identity_chaining_assertion(
             request,
             claims,
             sub,
             target_as,
             resource_claim,
             scope,
             binding,
             requested_type
           ) do
      issued = token_issued_event(request, sub, scope, "token_exchange", "N_A", binding)
      {:ok, response, [issued]}
    else
      {:error, %OAuthError{} = err} ->
        {:error, err}

      {:error, :revoked} ->
        {:error, error(@error_invalid_grant, "subject token is invalid", reason: :subject_token_revoked)}

      {:error, _reason} ->
        {:error, error(@error_invalid_grant, "subject token is invalid", reason: :subject_token_invalid)}
    end
  end

  # The host's private authorization state rides with the code inside the
  # canonical grant `:claims` (`AttestoPhoenix.AuthorizationCodePrivateContext`).
  # Lift it off the grant BEFORE anything reads claims, so it can never be
  # surfaced as an OIDC claim, minted into a token, or carried into token
  # exchange: from here on the grant looks exactly like one that never had it.
  defp take_private_context(config, grant) do
    claims = Callback.map_value(grant, :claims)

    case PrivateContext.pop(if(is_map(claims), do: claims, else: %{})) do
      {nil, _claims} ->
        {:ok, grant, nil}

      {:invalid, _claims} ->
        # A reserved key holding a non-map is a tampered or corrupted row, not
        # host state. Fail closed rather than hand it to the callback.
        Logger.error("authorization code carried a malformed private context; no token was issued")

        {:error, authorization_code_error(:invalid_code_context)}

      {private_context, remaining} ->
        if Config.authorization_code_completion_fun(config) do
          {:ok, %{grant | claims: remaining}, private_context}
        else
          # The issuing node persisted state that this node has no callback to
          # enforce, such as when its callback configuration or behaviour module
          # is unavailable. Issuing tokens here would silently skip the host's
          # completion policy, so refuse instead. Deploy callback-capable nodes
          # before enabling private context; an older package version cannot be
          # detected by this check.
          Logger.error(
            "authorization code carries private context but no :authorization_code_completion callback is configured; no token was issued"
          )

          {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
        end
    end
  end

  # The authorization code is already atomically claimed by `redeem_code/5`.
  # When configured, the completion callback wraps the remaining synchronous
  # work so a host may serialize it with its own subject-revocation transaction.
  # The absent-callback path executes that work directly, preserving the old
  # execution order. No code or minted token is included in the callback
  # context. The continuation is trusted same-process host code: its closure
  # can be inspected or retained by that host, so this boundary is not a
  # sandbox for protocol secrets.
  defp complete_authorization_code(request, code, grant, private_context, scope, audience, token_type, binding) do
    %{config: config} = request

    context = %{
      client_id: token_client_id(request),
      subject: grant.subject,
      family_id: grant.family_id,
      private_context: private_context
    }

    case Config.authorization_code_completion_fun(config) do
      nil ->
        finish_authorization_code(request, code, grant, scope, audience, token_type, binding)

      callback ->
        Continuation.run(
          code_completion_profile(),
          &Callback.invoke(callback, &1),
          context,
          fn -> finish_authorization_code(request, code, grant, scope, audience, token_type, binding) end
        )
    end
  end

  defp finish_authorization_code(request, code, grant, scope, audience, token_type, binding) do
    %{config: config} = request
    credential_ids = code_credential_ids(request, grant, scope)

    with {:ok, response} <-
           mint(
             request,
             grant.subject,
             scope,
             token_type,
             binding,
             Map.merge(
               access_token_claims(grant, credential_ids),
               authorization_grant_id_claims(config, grant.family_id)
             ),
             # RFC 8707 §2.2: the access token's `aud` is the resource set the
             # user authorized (bound to the code), optionally narrowed by a
             # request-time `resource` — never widened by one. RFC 9470: carry
             # the authentication context (`acr`/`auth_time`) the code recorded
             # at authorize onto the access token for step-up enforcement.
             audience_opts(audience) ++ auth_context_opts(Callback.map_value(grant, :claims))
           ),
         # OIDC Core §3.1.3.3: when the request was an OpenID Connect
         # Authentication Request (granted scope contains `openid`), the token
         # response additionally carries an ID Token.
         {:ok, response} <- maybe_mint_id_token(request, grant, scope, code, response) do
      # OpenID4VCI 1.0 (2025-09-16) §6.2 / RFC 9396 §7: when the
      # code carried `openid_credential` credential_configuration_ids
      # (`access_token_claims/2` already folded the effective filtered list into
      # the minted access token above), echo the granted `authorization_details`
      # on the token response. Omitted entirely for a plain authorization_code
      # grant that carried none — this leaves every non-OID4VCI flow byte-identical.
      response =
        maybe_echo_credential_authorization_details(response, %{
          claims: %{"credential_configuration_ids" => credential_ids}
        })

      issued = token_issued_event(request, grant.subject, scope, "authorization_code", token_type, binding)

      # RFC 8707 §2.2: a token-request `resource` subset audiences only this
      # access token; any refresh token returned is bound to the full
      # original grant.
      issue_authorization_code_response(
        request,
        code,
        grant,
        scope,
        grant.resource,
        {token_type, binding},
        response,
        [issued]
      )
    end
  end

  # What `Continuation.run/4` needs to know about authorization-code
  # completion: its names in log lines, what counts as success, and the fixed
  # refusal. The contract itself (one invocation, same process, result returned
  # unchanged) is `Continuation`'s.
  defp code_completion_profile do
    %{
      callback: "authorization code completion callback",
      continuation: "authorization code continuation",
      work: "authorization code completion",
      not_done: "no token was issued",
      no_success: "no successful token response was returned",
      no_response: "completion did not succeed and no token response was returned",
      # The host may have committed before failing. The code is then
      # finalized, so the client's retry presents a successfully consumed
      # code, and reuse detection revokes that response's access token and the
      # refresh-token family descended from that redemption.
      after_success:
        "the code may already be finalized, and a client retry may trigger code-reuse " <>
          "detection and revoke that response's access token and refresh family",
      state_key: {__MODULE__, :authorization_code_continuation},
      succeeded?: &match?({:ok, _response, _events}, &1),
      well_formed?: &token_result?/1,
      refusal: {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    }
  end

  defp token_result?({:ok, response, events}) when is_map(response) and is_list(events), do: true
  defp token_result?({:error, %OAuthError{}}), do: true
  defp token_result?(_other), do: false

  # RFC 6749 §4.1.4 / §6: optionally issue an initial refresh token so the
  # client can refresh without re-running the authorization flow. The core
  # composition API owns issuance and binds the returned family ID inside the
  # same success path; callers never pass a family identifier back to
  # authorization-code finalization.
  defp issue_authorization_code_response(request, code, grant, scope, resource, sender, response, events) do
    %{config: config, client: client} = request

    if grant_store(config, :refresh_store) && issue_refresh_token?(config, client, scope) do
      case issue_authorization_code_refresh_token(
             request,
             code,
             grant,
             scope,
             resource,
             sender,
             response,
             events
           ) do
        {:ok, response, events} -> {:ok, response, events}
        {:error, %OAuthError{}} = error -> error
      end
    else
      # No refresh token is issued, so the original grant provenance remains
      # the only family metadata and the legacy finalize/3 API is correct.
      :ok = record_code_access_token(config, grant, response, code)

      case AuthorizationCode.finalize(grant_store(config, :code_store), code, grant) do
        :ok -> {:ok, response, events}
        {:error, :invalid_grant} -> {:error, authorization_code_error(:invalid_finalize)}
      end
    end
  end

  # Pass the request client ID so verification can check the signed
  # `client_id`. Return `invalid_request` for a missing assertion (RFC 6749
  # §5.2) and `invalid_grant` for trust, key lookup, or validation failures
  # (ID-JAG draft -06 §4.4.3). Give callers the same error for an unknown
  # issuer and a failed signature so the response hides trust relationships.
  defp jwt_bearer_authorize(%Request{config: config, client: client, params: params} = request) do
    case JwtBearer.prepare(config, token_client_id(request), params, host_client(client)) do
      {:ok, result} ->
        {:ok, result}

      {:error, :missing_assertion} ->
        {:error, error(@error_invalid_request, "assertion is required", reason: :missing_parameter)}

      {:error, _reason} ->
        {:error, error(@error_invalid_grant, "the identity assertion is invalid", reason: :identity_assertion_invalid)}
    end
  end

  # Return `access_denied` when local subject resolution or principal policy
  # refuses a verified ID-JAG. Omit the reason to avoid disclosing user details
  # (ID-JAG draft -06 §§4.4.3 and 10).
  defp resolve_jwt_bearer_subject(config, %{claims: claims, issuer_context: context}) do
    case JwtBearer.resolve_subject(config, claims, context) do
      {:ok, subject} -> {:ok, subject}
      {:error, :subject_denied} -> {:error, OAuthError.new(@error_access_denied, nil, reason: :subject_denied)}
    end
  end

  defp build_jwt_bearer_principal(config, client, subject, scope) do
    case build_principal(config, client, subject, scope) do
      {:ok, principal} -> {:ok, principal}
      {:error, :access_denied} -> {:error, OAuthError.new(@error_access_denied, nil, reason: :subject_denied)}
      {:error, reason} -> mint_failure("token mint failed", reason)
    end
  end

  # Keep signed authorization details only for configured types. Include those
  # details in the token and response (ID-JAG draft -06 §4.4.1 and RFC 9396
  # §§7 and 9.1).
  defp jwt_bearer_authorization_details(config, %{"authorization_details" => details}) do
    types = Config.jwt_bearer_authorization_details_types(config)
    Enum.filter(details, &(&1["type"] in types))
  end

  defp jwt_bearer_authorization_details(_config, _claims), do: []

  # When the client requests no scope, default to the assertion's scope ceiling
  # (mirrors token exchange); an absent ceiling leaves the request empty so the
  # host `:authorize_scope` policy alone decides.
  defp jwt_bearer_requested_scope(params, ceiling) do
    case parse_requested_scope(params) do
      [] when is_list(ceiling) -> ceiling
      requested -> requested
    end
  end

  # ID-JAG draft -06 §4.4.1: the granted scope MUST be within the assertion's `scope` claim
  # when it carries one. The host `:authorize_scope` callback never sees the
  # assertion, so the library enforces the ceiling before delegating. An absent
  # ceiling (`nil`) imposes no bound.
  defp require_scope_within_ceiling(_requested, nil), do: :ok

  defp require_scope_within_ceiling(requested, ceiling) when is_list(ceiling) do
    case requested -- ceiling do
      [] ->
        :ok

      _exceeded ->
        {:error, error(@error_invalid_scope, "requested scope exceeds the assertion", reason: :scope_exceeds_grant)}
    end
  end

  # RFC 6749 §3.3: host policy may narrow the requested scope but cannot add a
  # value the client did not request. An empty request retains OAuth's normal
  # server-defined default-scope behavior; signed/grant-specific ceilings are
  # enforced separately even in that case.
  defp require_granted_scope_within_request(granted, requested) do
    case ScopeAuthorization.within_request?(granted, requested) do
      true ->
        :ok

      false ->
        {:error,
         error(@error_invalid_scope, "scope policy exceeded the requested scope", reason: :scope_exceeds_request)}
    end
  end

  # Persisted authorization grants are ceilings even when their stored scope is
  # empty. Host scope policy may narrow those grants, but it must never create a
  # scope the resource owner (or credential offer) did not authorize.
  defp require_granted_scope_within_ceiling(granted, ceiling) when is_list(ceiling) do
    case granted -- ceiling do
      [] ->
        :ok

      _added ->
        {:error,
         error(@error_invalid_scope, "scope policy exceeded the authorized scope", reason: :scope_exceeds_grant)}
    end
  end

  # ID-JAG draft -06 §9.11.1 / RFC 9449: an ID-JAG carrying `cnf.jkt` is proof-of-possession
  # authority, not a bearer assertion. The token request must demonstrate the
  # same DPoP key; a missing, mTLS, or different-key binding is invalid_grant.
  defp require_jwt_bearer_cnf(%{"cnf" => %{"jkt" => expected}}, binding) do
    if SenderConstraint.binding_jkt(binding) == expected,
      do: :ok,
      else:
        {:error,
         error(@error_invalid_grant, "the identity assertion sender binding is invalid",
           reason: :identity_assertion_binding_invalid
         )}
  end

  defp require_jwt_bearer_cnf(_claims, _binding), do: :ok

  # Return the same generic `invalid_grant` when the client reuses an ID-JAG
  # (ID-JAG draft -06 §4.4.4).
  defp commit_jwt_bearer_replay(config, replay_claim) do
    case JwtBearer.commit_replay_claim(config, replay_claim) do
      :ok ->
        :ok

      {:error, :replay} ->
        {:error, error(@error_invalid_grant, "the identity assertion is invalid", reason: :identity_assertion_replay)}
    end
  end

  # The signed `resource` claim is an authorization ceiling. If the token
  # request omits `resource`, use the assertion's set; if it supplies one, it
  # may narrow that set but must never select another locally allowed resource.
  defp jwt_bearer_resource_audience(config, client, params, %{"resource" => signed}) do
    with {:ok, signed_resources} <- validate_assertion_resources(signed),
         {:ok, requested} <- validate_resource_param(params),
         selected = if(requested == [], do: signed_resources, else: requested),
         :ok <- require_resource_within_assertion(selected, signed_resources) do
      authorize_resources(config, client, selected)
    end
  end

  defp jwt_bearer_resource_audience(config, client, params, _claims) do
    request_resource_audience(config, client, params)
  end

  defp validate_assertion_resources(resource) do
    case ResourceIndicator.validate(resource) do
      {:ok, [_ | _] = resources} ->
        {:ok, resources}

      _ ->
        {:error,
         error(@error_invalid_grant, "the identity assertion resource is invalid", reason: :identity_assertion_invalid)}
    end
  end

  defp require_resource_within_assertion(requested, signed) do
    if Enum.all?(requested, &(&1 in signed)),
      do: :ok,
      else:
        {:error,
         error(@error_invalid_target, "the requested resource exceeds the identity assertion",
           reason: :resource_exceeds_grant
         )}
  end

  # RFC 8707 §2: the request-time `resource` indicator(s) scope the issued access
  # token to the named protected resource(s) by setting its `aud`. Validation
  # (§2.1 absolute-URI syntax) and parsing live in the conn-free core primitive
  # `Attesto.ResourceIndicator`; authorization (§2.2) is against the set of
  # resources this server will mint for `client` (`Config.allowed_resources/2`:
  # the server's own `:audience` plus any configured / per-client allow-listed
  # resources). Returns `{:ok, [resource]}` (possibly `[]` when none was
  # requested - the `config.audience` default), or `invalid_target`.
  #
  # This is the request-time path, used by grants whose resource arrives on the
  # token request (`client_credentials`, token exchange, jwt-bearer). The
  # `authorization_code` and `refresh_token` grants instead mint `aud` from the
  # resource set BOUND to the grant at authorization time.
  defp request_resource_audience(config, client, params) do
    with {:ok, resources} <- validate_resource_param(params) do
      authorize_resources(config, client, resources)
    end
  end

  defp validate_resource_param(params) do
    case ResourceIndicator.validate(Map.get(params, "resource")) do
      {:ok, resources} ->
        {:ok, resources}

      {:error, :invalid_target} ->
        {:error,
         error(@error_invalid_target, "resource is not a valid absolute-URI indicator (RFC 8707 §2.1)",
           reason: :resource_invalid
         )}
    end
  end

  # RFC 8707 §2.2: a client may only target a resource this server serves for it;
  # any other resource is `invalid_target` so the AS never mints a token for a
  # resource it does not serve (and a client cannot mis-audience a token to a
  # sibling resource it was not granted).
  defp authorize_resources(config, client, resources) do
    case ResourceIndicator.authorize(resources, Config.allowed_resources(config, client)) do
      {:ok, resources} ->
        {:ok, resources}

      {:error, :invalid_target} ->
        {:error,
         error(@error_invalid_target, "the requested resource is not served by this authorization server",
           reason: :resource_not_allowed
         )}
    end
  end

  # RFC 8707: a `resource` presented at authorization-code redemption may NARROW
  # the set the code was bound to (a subset the user already authorized) but never
  # widen it — a requested resource outside the bound set is `invalid_target`, and
  # a malformed one is rejected (§2.1). Absent, the full bound set is used.
  defp resolve_code_resource(grant, params) do
    case ResourceIndicator.validate(Map.get(params, "resource")) do
      {:ok, []} ->
        {:ok, grant.resource}

      {:ok, requested} ->
        if Enum.all?(requested, &(&1 in grant.resource)),
          do: {:ok, requested},
          else:
            {:error,
             error(@error_invalid_target, "the requested resource is not within the grant",
               reason: :resource_exceeds_grant
             )}

      {:error, :invalid_target} ->
        {:error,
         error(@error_invalid_target, "resource is not a valid absolute-URI indicator (RFC 8707 §2.1)",
           reason: :resource_invalid
         )}
    end
  end

  # The `Attesto.Token.mint/3` opt carrying the RFC 8707 resource audience(s); an
  # empty set adds no opt, so `mint/3` keeps its `config.audience` default.
  defp audience_opts([]), do: []
  defp audience_opts(resources) when is_list(resources), do: [audience: resources]

  # RFC 9470 / OIDC Core §2: the `Attesto.Token.mint/3` opts carrying the
  # authentication context (`acr` / `auth_time`) onto the access token, read from
  # the source map (an authorization code's `claims`, where the authorize
  # controller's code_claims/2 recorded the host-asserted values; string keys).
  # Absent values add no opt, so a flow that never established an auth context
  # (machine grants) mints no acr/auth_time and fails closed against step-up.
  defp auth_context_opts(source) when is_map(source) do
    []
    |> put_optional_kw(:acr, valid_acr(Map.get(source, "acr")))
    |> put_optional_kw(:auth_time, valid_auth_time(Map.get(source, "auth_time")))
  end

  defp auth_context_opts(_source), do: []

  # As above but from a refresh-token context map (atom keys `:acr`/`:auth_time`).
  defp context_auth_context_opts(context) when is_map(context) do
    []
    |> put_optional_kw(:acr, valid_acr(Map.get(context, :acr)))
    |> put_optional_kw(:auth_time, valid_auth_time(Map.get(context, :auth_time)))
  end

  defp valid_acr(acr) when is_binary(acr) and acr != "", do: acr
  defp valid_acr(_acr), do: nil
  defp valid_auth_time(t) when is_integer(t) and t >= 0, do: t
  defp valid_auth_time(_t), do: nil

  # ── Grant-state delegation (Attesto core) ────────────────────────────────

  # Preserve an explicit empty `code_verifier` string so RFC 9700 §4.8.2
  # refusal fires even when a client presents `code_verifier=""` against a code
  # issued without a challenge. Non-string values fail closed with
  # `invalid_grant`.
  defp fetch_code_verifier(_config, _client, params) do
    case Map.fetch(params, "code_verifier") do
      :error -> {:ok, nil}
      {:ok, nil} -> {:ok, nil}
      {:ok, value} when is_binary(value) -> {:ok, value}
      {:ok, _invalid} -> {:error, authorization_code_error(:pkce_failed)}
    end
  end

  # Defense in depth against a host-written `Attesto.CodeStore` that drops
  # `code_challenge` and returns `nil` on read: when `RequestPolicy.require_pkce?/2`
  # (or `:none` client authentication) requires PKCE for this client/profile,
  # refuse a live code whose stored challenge is missing or empty with
  # `invalid_grant` before claiming the code or minting any token. Non-live
  # records still reach `AuthorizationCode.redeem/4` so code-replay revocation
  # remains active.
  defp require_stored_pkce_challenge(%Request{config: config, client: client, client_auth_method: method}, code) do
    if method == :none or RequestPolicy.require_pkce?(config, client) do
      store = grant_store(config, :code_store)
      Attesto.CodeStore.validate!(store)

      case store.read(Attesto.Secret.hash(code)) do
        {:ok, %{state: :live, data: %{code_challenge: challenge}}}
        when is_binary(challenge) and challenge != "" ->
          :ok

        {:ok, %{state: :live, data: %{code_challenge: _missing_or_empty}}} ->
          {:error, authorization_code_error(:pkce_failed)}

        {:ok, _other_record} ->
          :ok

        :error ->
          :ok

        _invalid ->
          raise RuntimeError, "#{inspect(store)}.read/1 violated its grant-store return contract"
      end
    else
      :ok
    end
  end

  # Commit the deferred DPoP replay claim, but only once the caller has been
  # shown to hold the grant it is presenting - WITHOUT consuming it.
  #
  # Ordering here has two failure modes and they pull in opposite directions.
  # Committing before any grant check lets an unauthenticated caller write to
  # the replay store (a public client presents no credential, so at that point
  # the caller may be anyone). Committing after redemption means a replayed
  # proof burns a real grant: the code is consumed, or the refresh parent is
  # rotated and a successor persisted, and only then is the request refused -
  # so a legitimate holder loses a credential to someone else's replay.
  #
  # A non-destructive existence check separates the two. Seeing the grant proves
  # the caller holds something real, which is all the replay store needs before
  # accepting a write; the destructive step then happens after the proof has
  # been accepted, so a refusal consumes nothing.
  defp commit_claim_for_presented_grant(%Request{}, _kind, _presented, nil), do: :ok

  defp commit_claim_for_presented_grant(%Request{config: config} = request, kind, presented, pending) do
    if grant_present?(request, kind, presented) do
      SenderConstraint.commit_replay_claim(config, pending)
    else
      # The grant is absent or unusable. Say so without touching the replay
      # store: this caller has proved nothing, which is exactly the case the
      # deferral exists for. The destructive path below will produce the real
      # error.
      :ok
    end
  end

  defp grant_present?(%Request{config: config}, :code, code) do
    store = grant_store(config, :code_store)
    Attesto.CodeStore.validate!(store)

    case store.read(Attesto.Secret.hash(code)) do
      {:ok, %{state: :live}} -> true
      {:ok, _record} -> false
      :error -> false
      _invalid -> raise RuntimeError, "#{inspect(store)}.read/1 violated its grant-store return contract"
    end
  end

  defp grant_present?(request, :refresh, token), do: match?({:ok, _record}, presented_refresh_record(request, token))

  # The token endpoint reads a presented refresh token before rotation in three
  # places: the credential authorization-details check, the DPoP replay claim,
  # and the `:refresh_completion` context. Each treats a token that is not
  # bound to the requesting client and this issuer as absent, the same as an
  # unknown token, so a client the token was not issued to learns nothing about
  # it, causes no replay-store write, and never reaches the host callback.
  # Rotation then refuses it with the generic refresh description.
  defp presented_refresh_record(%Request{config: config} = request, presented) do
    store = grant_store(config, :refresh_store)

    case store && store.get(Attesto.Secret.hash(presented)) do
      {:ok, %{data: %{} = data} = record} ->
        if refresh_bound_to_request?(data, request), do: {:ok, record}, else: :error

      {:ok, _record} ->
        :error

      result when result in [nil, :error] ->
        :error

      _invalid ->
        raise RuntimeError, "#{inspect(store)}.get/1 violated its grant-store return contract"
    end
  end

  defp refresh_bound_to_request?(data, %Request{config: config} = request) do
    client_bound? =
      case Map.get(data, :client_id) do
        nil -> true
        client_id -> client_id == token_client_id(request)
      end

    client_bound? and Attesto.RefreshToken.issuer_matches?(data, config.issuer)
  end

  defp redeem_code(%Request{config: config} = request, code, verifier, redirect_uri, jkt) do
    params =
      %{
        redirect_uri: redirect_uri,
        client_id: token_client_id(request)
      }
      |> MapParams.put_optional(:code_verifier, verifier)
      |> MapParams.put_optional(:dpop_jkt, jkt)

    case AuthorizationCode.redeem(grant_store(config, :code_store), code, params) do
      {:ok, grant} ->
        {:ok, grant}

      # OAuth 2.0 Security BCP §4.13 / RFC 6749 §4.1.2: a re-presented,
      # already-redeemed code is the reuse attack signal. Revoke access tokens
      # and the refresh family linked to the first redemption before answering
      # - the captured code and any tokens it spawned are now compromised -
      # then fail closed with the generic `invalid_grant` so the replay learns
      # nothing on the wire.
      {:error, {:reuse, meta}} ->
        revoke_reused_access_tokens(config, meta, code)
        revoke_reused_family(config, meta)
        {:error, authorization_code_error(:reuse_detected)}

      {:error, reason} ->
        {:error, authorization_code_error(reason)}
    end
  end

  # RFC 8628 §3.4/§3.5: poll the device-code store for the authenticated client's
  # `device_code`, carrying the DPoP holder-of-key the token request demonstrated
  # (matched against any pre-bound key). The §3.5 polling signals map to their
  # own wire error codes; only a genuinely bad/unknown code is `invalid_grant`.
  # A polling grant (device, CIBA) whose record was found, matched to this
  # client and to this DPoP key, but which is not yet approved, returns
  # `authorization_pending` or `slow_down`. Those are REFUSALS to the caller but
  # they are proof the caller holds a real grant - the state machine checked
  # expiry, client identity and key binding before producing them - so the
  # proof's `jti` must still be claimed. Otherwise one captured proof polls
  # forever and is never recorded, which is precisely the replay RFC 9449 §11.1
  # exists to stop.
  #
  # An unknown, expired, denied, wrong-client or wrong-key grant proves nothing
  # and must NOT reach the store.
  #
  # Unlike the code and refresh paths, the claim here still lands after the
  # approved grant is consumed: `poll/2` on these stores is rate-limiting, so
  # there is no side-effect-free peek to gate on. The exposure is narrower -
  # burning a device code requires already holding the victim's device code.
  defp commit_claim_for_polling_grant(config, redemption, pending) do
    if pending && polling_grant_validated?(redemption) do
      SenderConstraint.commit_replay_claim(config, pending)
    else
      :ok
    end
  end

  defp polling_grant_validated?({:ok, _grant}), do: true

  defp polling_grant_validated?({:error, %OAuthError{error: error}})
       when error in [@error_authorization_pending, @error_slow_down], do: true

  defp polling_grant_validated?(_other), do: false

  defp redeem_device_code(%Request{config: config} = request, device_code, jkt) do
    store = Config.device_code_store(config)
    interval = config |> Config.device_authorization() |> Keyword.get(:poll_interval_seconds, 5)

    params =
      %{client_id: token_client_id(request)}
      |> MapParams.put_optional(:dpop_jkt, jkt)

    case DeviceCode.redeem(store, device_code, params, interval: interval) do
      {:ok, grant} -> {:ok, grant}
      {:error, reason} -> {:error, device_grant_error(reason)}
    end
  end

  defp redeem_pre_authorized_code(%Request{config: config}, code, params) do
    case grant_store(config, :pre_authorized_code_store) do
      store when is_atom(store) and not is_nil(store) ->
        tx_params =
          if Map.has_key?(params, "tx_code"),
            do: %{tx_code: params["tx_code"]},
            else: %{}

        case Attesto.PreAuthorizedCode.redeem(store, code, tx_params) do
          {:ok, grant} -> {:ok, grant}
          {:error, reason} -> {:error, pre_authorized_code_error(reason)}
        end

      _ ->
        {:error,
         error(@error_unsupported_grant_type, "pre-authorized_code grant is not configured",
           reason: :unsupported_grant_type
         )}
    end
  end

  defp pre_authorized_code_error(reason) do
    case Callback.map_value(%{reason: reason}, :reason) do
      :invalid_grant ->
        error(@error_invalid_grant, "the pre-authorized code is invalid", reason: :pre_authorized_code_invalid)

      :expired ->
        error(@error_invalid_grant, "the pre-authorized code has expired", reason: :pre_authorized_code_expired)

      :tx_code_required ->
        error(@error_invalid_grant, "transaction code required", reason: :pre_authorized_code_tx_code_invalid)

      :tx_code_mismatch ->
        error(@error_invalid_grant, "transaction code mismatch", reason: :pre_authorized_code_tx_code_invalid)

      :tx_code_unexpected ->
        error(@error_invalid_grant, "transaction code was not expected", reason: :pre_authorized_code_tx_code_invalid)

      _ ->
        error(@error_invalid_grant, "the pre-authorized code is invalid", reason: :pre_authorized_code_invalid)
    end
  end

  # RFC 8628 §3.5: render each polling outcome with its OWN error code. The
  # client distinguishes "keep polling" (authorization_pending / slow_down) from
  # a terminal failure (expired_token / access_denied) — collapsing them to
  # invalid_grant would break the polling loop.
  defp device_grant_error(:authorization_pending),
    do: error(@error_authorization_pending, "the authorization request is still pending", reason: :device_code_pending)

  defp device_grant_error(:slow_down),
    do: error(@error_slow_down, "polling too frequently; slow down", reason: :device_code_slow_down)

  defp device_grant_error(:expired_token),
    do: error(@error_expired_token, "the device code has expired", reason: :device_code_expired)

  defp device_grant_error(:access_denied),
    do: error(@error_access_denied, "the user denied the request", reason: :device_code_denied)

  defp device_grant_error(_reason),
    do: error(@error_invalid_grant, "the device code is invalid", reason: :device_code_invalid)

  # CIBA Core §10.1/§11: redeem the authenticated client's `auth_req_id`,
  # carrying the DPoP holder-of-key the token request demonstrated (matched
  # against any key pre-bound at issue). The §11 polling signals map to their
  # own wire error codes; only a bad/unknown/wrong-client request is
  # `invalid_grant`.
  defp redeem_ciba(%Request{config: config} = request, auth_req_id, jkt) do
    store = Config.ciba_store(config)

    params =
      %{client_id: token_client_id(request)}
      |> MapParams.put_optional(:dpop_jkt, jkt)

    case Attesto.CIBA.redeem(store, auth_req_id, params, []) do
      {:ok, grant} -> {:ok, grant}
      {:error, reason} -> {:error, ciba_grant_error(reason)}
    end
  end

  # CIBA Core §11: render each redemption outcome with its OWN error code so the
  # client distinguishes "keep polling" (authorization_pending / slow_down) from
  # a terminal failure (expired_token / access_denied). A push-mode request
  # redeemed at the token endpoint is `unauthorized_client` (§11); everything
  # else (unknown / wrong-client / wrong-DPoP / consumed) is `invalid_grant`.
  defp ciba_grant_error(:authorization_pending),
    do: error(@error_authorization_pending, "the authentication request is still pending", reason: :ciba_pending)

  defp ciba_grant_error(:slow_down),
    do: error(@error_slow_down, "polling too frequently; slow down", reason: :ciba_slow_down)

  defp ciba_grant_error(:expired_token),
    do: error(@error_expired_token, "the authentication request has expired", reason: :ciba_expired)

  defp ciba_grant_error(:access_denied),
    do: error(@error_access_denied, "the user denied the request", reason: :ciba_denied)

  defp ciba_grant_error(:unauthorized_client),
    do:
      error(:unauthorized_client, "a push-mode request must not be redeemed at the token endpoint",
        reason: :ciba_unauthorized_client
      )

  defp ciba_grant_error(_reason),
    do: error(@error_invalid_grant, "the authentication request is invalid", reason: :ciba_invalid)

  # RFC 9470: fold the CIBA Grant's struct-level acr/auth_time into its `claims`
  # so the shared refresh-issuance path (`issue_initial_refresh_token`, which
  # reads them from `claims`) seeds the refresh family with the real
  # authentication event, exactly as the authorization-code grant does.
  defp ciba_refresh_grant(grant) do
    claims =
      grant.claims
      |> MapParams.put_optional("acr", valid_acr(grant.acr))
      |> MapParams.put_optional("auth_time", valid_auth_time(grant.auth_time))

    %{grant | claims: claims}
  end

  # RFC 9470 / OIDC Core §2: the CIBA Grant carries the satisfied `acr` and the
  # `auth_time` of the out-of-band authentication as struct fields (not in a
  # claims map like the authorization code), so read them directly onto the
  # access token. Absent values add no opt (fail closed against step-up).
  defp ciba_auth_context_opts(%{acr: acr, auth_time: auth_time}) do
    []
    |> put_optional_kw(:acr, valid_acr(acr))
    |> put_optional_kw(:auth_time, valid_auth_time(auth_time))
  end

  # CIBA Core §10.1: the token response from a CIBA grant always carries an ID
  # Token (the request scope always contains `openid`, CIBA §7.1). It carries
  # `sub`/`acr`/`auth_time` and `at_hash`, but no `nonce` (CIBA has none) and no
  # `c_hash` (there is no authorization code). Gated on `openid` defensively.
  defp maybe_mint_ciba_id_token(%Request{} = request, grant, scope, response) do
    if @openid_scope in scope do
      mint_ciba_id_token(request, grant, scope, response)
    else
      {:ok, response}
    end
  end

  defp mint_ciba_id_token(%Request{config: config, client: client} = request, grant, scope, response) do
    case token_client_id(request) do
      client_id when is_binary(client_id) and client_id != "" ->
        opts =
          [access_token: response.access_token]
          # FAPI-CIBA Draft 04 §4.1.1: `acr` REQUIRED in the ID Token when the client
          # requested `acr_values` (the approval recorded the satisfied value).
          |> put_optional_kw(:acr, valid_acr(grant.acr))
          |> put_optional_kw(:auth_time, valid_auth_time(grant.auth_time))
          |> put_optional_kw(:extra_claims, ciba_id_token_extra_claims(config, client, grant, scope))
          |> put_id_token_policy(config, client_id)

        case mint_client_id_token(config, client, grant.subject, client_id, opts) do
          {:ok, id_token} ->
            {:ok, Map.put(response, :id_token, id_token)}

          {:error, reason} ->
            Logger.error("ciba id token mint failed", reason: LogMetadata.term(reason))
            {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
        end

      _ ->
        Logger.error("ciba id token mint failed: missing client_id")
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  # OIDC Core §5.4/§5.5: host-sourced extra ID Token claims (e.g. `email`),
  # sourced from the `:build_id_token_claims` callback. CIBA carries no OIDC
  # `claims` request parameter, so the requested-claims argument is nil.
  defp ciba_id_token_extra_claims(config, client, grant, scope) do
    case Config.build_id_token_claims_fun(config) do
      nil ->
        nil

      callback ->
        case invoke(callback, [host_client(client), grant.subject, scope, nil]) do
          map when is_map(map) and map_size(map) > 0 -> map
          _ -> nil
        end
    end
  end

  # The replayed code's first-redemption context is the
  # `Attesto.CodeStore.redemption()` map (always a map per that callback's
  # spec). Read the `:family_id` under both atom and string keys so a store
  # that serialised it either way is honoured; absent it, return nil and the
  # caller treats revocation as a no-op.
  defp reuse_family_id(meta) do
    Map.get(meta, :family_id) || Map.get(meta, "family_id")
  end

  defp revoke_reused_family(config, meta) do
    store = grant_store(config, :refresh_store)

    case reuse_family_id(meta) do
      family_id when is_binary(family_id) and family_id != "" ->
        if store && function_exported?(store, :revoke_family, 1) do
          :ok = store.revoke_family(family_id)

          :ok
        else
          raise RuntimeError, "refresh store does not support family revocation"
        end

      _ ->
        :ok
    end
  end

  defp revoke_reused_access_tokens(config, meta, code) do
    store = grant_store(config, :code_store)

    Attesto.CodeStore.validate!(store)

    case reuse_family_id(meta) do
      family_id when is_binary(family_id) and family_id != "" ->
        :ok = store.revoke_family_access_tokens(family_id)

      _ ->
        :ok = store.revoke_access_token_for_code(Attesto.Secret.hash(code))
    end
  end

  # The request-time `resource` on a refresh selects a subset of the bound set
  # for the new access token (the core enforces subset-only and keeps the full
  # set on the rotated refresh token). An absent parameter (`{:ok, []}` from the
  # validator) becomes `nil` so the full granted set is used; a
  # present-but-malformed value is `invalid_target`.
  defp refresh_requested_resource(params) do
    case ResourceIndicator.validate(Map.get(params, "resource")) do
      {:ok, []} ->
        {:ok, nil}

      {:ok, resources} ->
        {:ok, resources}

      {:error, :invalid_target} ->
        {:error,
         error(@error_invalid_target, "resource is not a valid absolute-URI indicator (RFC 8707 §2.1)",
           reason: :resource_invalid
         )}
    end
  end

  # Everything from rotation on: the work a `:refresh_completion` host runs
  # through its continuation. Rotation is the first step, so a host that
  # refuses before calling the continuation, or whose transaction rolls back,
  # has not consumed the presented token.
  defp finish_refresh(request, presented, {requested, requested_credentials, resource}, token_type, binding) do
    %{config: config, client: client} = request

    with {:ok, rotated} <-
           rotate_refresh(
             request,
             presented,
             requested,
             resource,
             binding
           ),
         {:ok, scope} <-
           authorize_scope(config, client, rotated.context.scope, refresh_resources(rotated.context)),
         :ok <- require_granted_scope_within_ceiling(scope, rotated.context.scope),
         credential_claims = refresh_credential_claims(request, rotated.context, scope, requested_credentials),
         requested_claims = refresh_requested_claims(rotated.context),
         {:ok, family_lifetime_opts} <- refresh_family_lifetime_opts(rotated),
         {:ok, response} <-
           mint_refresh(
             request,
             rotated,
             scope,
             token_type,
             binding,
             requested_claims
             |> Map.merge(credential_claims)
             |> Map.merge(refresh_authorization_grant_id_claims(config, rotated)),
             # RFC 9470: the refresh context carries the ORIGINAL acr/auth_time
             # (never re-stamped on rotation), so the refreshed access token
             # reports the real authentication event.
             audience_opts(rotated.context.resource) ++
               context_auth_context_opts(rotated.context) ++ family_lifetime_opts
           ),
         :ok <- link_family_access_token(config, rotated.family_id, response.access_token) do
      response =
        response
        |> put_refresh_response(rotated, config)
        |> maybe_echo_credential_authorization_details(%{claims: credential_claims})

      {:ok, response,
       [refresh_rotated_event(request, rotated.context.subject, scope, "refresh_token", token_type, binding)]}
    end
  end

  # A family issued with `:refresh_token_max_lifetime` ends at a fixed
  # deadline. The core caps every successor refresh token at it; an
  # access token minted at refresh is capped at it too, so the grant ends when
  # the family does. A deadline already reached refuses the mint.
  defp refresh_family_lifetime_opts(%{context: %{family_expires_at: deadline}}) when is_integer(deadline) do
    now = Attesto.NumericDate.now([])

    if deadline > now,
      do: {:ok, [now: now, lifetime: deadline - now]},
      else: {:error, refresh_grant_error(:expired)}
  end

  defp refresh_family_lifetime_opts(_rotated), do: {:ok, []}

  # With no `:refresh_completion` callback the work runs directly, in the order
  # it always has. With one, the host receives a secret-free description of the
  # stored grant and runs the work through its continuation.
  defp complete_refresh(%Request{config: config} = request, presented, work) do
    with callback when not is_nil(callback) <- Config.refresh_completion_fun(config),
         {:ok, context} <- refresh_completion_context(request, presented) do
      try do
        complete_refresh_under_lock(config, context.family_id, fn ->
          # Recheck under the lock before the host sees a revoked grant.
          case refresh_completion_context(request, presented) do
            {:ok, current} ->
              Continuation.run(refresh_completion_profile(), &Callback.invoke(callback, &1), current, work)

            :error ->
              {:error, refresh_grant_error(:invalid_grant)}
          end
        end)
      after
        enforce_detected_reuse(config, context.family_id)
      end
    else
      # No callback, or no stored record for the presented token: there is no
      # grant to describe to the host, and rotation produces the real error.
      _direct -> work.()
    end
  end

  defp complete_refresh_under_lock(config, family_id, work) do
    store = grant_store(config, :refresh_store)

    if function_exported?(store, :with_family_lock, 2) do
      result_key = {__MODULE__, make_ref()}

      try do
        case store.with_family_lock(family_id, fn ->
               result = work.()
               Process.put(result_key, result)
               result
             end) do
          {:ok, result} -> result
          {:error, _rollback} -> refresh_rollback_result(Process.get(result_key))
        end
      after
        Process.delete(result_key)
      end
    else
      work.()
    end
  end

  # A host's nested transaction may mark the enclosing retry transaction for
  # rollback. Preserve its refusal, but never a response minted before rollback.
  defp refresh_rollback_result({:error, %OAuthError{}} = error), do: error
  defp refresh_rollback_result({:error, %OAuthError{}, events} = error) when is_list(events), do: error
  defp refresh_rollback_result(_result), do: {:error, temporarily_unavailable_error()}

  # Read, without consuming it, the record the presented token names. Only
  # identifiers and policy inputs go to the host: no token, no token hash, no
  # successor material, no host claims.
  defp refresh_completion_context(%Request{} = request, presented) do
    case presented_refresh_record(request, presented) do
      {:ok, %{family_id: family_id, data: %{} = data}} ->
        claims = Map.get(data, :claims)

        {:ok,
         %{
           client_id: token_client_id(request),
           subject: Map.get(data, :subject),
           family_id: family_id,
           scope: Map.get(data, :scope, []),
           resource: Map.get(data, :resource, []),
           auth_time: Map.get(data, :auth_time),
           acr: Map.get(data, :acr),
           sid: if(is_map(claims), do: Map.get(claims, @refresh_session_id_claim))
         }}

      _absent ->
        :error
    end
  end

  # Reuse detection, and a `:build_refresh_principal` denial, revoke the family
  # inside the continuation. A host that
  # rolls its transaction back on every error would take that revocation with
  # it and leave a family with a replayed token alive, so the revocation is
  # applied again here, after the callback has returned and outside its
  # transaction, including when the callback raises. `revoke_family/1` is
  # idempotent.
  defp enforce_detected_reuse(config, family_id) do
    if Process.delete(@refresh_reuse_detected_key) == true and is_binary(family_id) do
      grant_store(config, :refresh_store).revoke_family(family_id)
    end

    :ok
  end

  defp refresh_completion_profile do
    %{
      callback: "refresh completion callback",
      continuation: "refresh continuation",
      work: "refresh completion",
      not_done: "no token was issued",
      no_success: "no successful token response was returned",
      no_response: "the refresh did not succeed and no token response was returned",
      after_success:
        "unless the host's transaction rolled back, the presented refresh token is already " <>
          "rotated and its successor was not returned; the client's retry depends on the retry grace",
      state_key: {__MODULE__, :refresh_continuation},
      succeeded?: &match?({:ok, _response, _events}, &1),
      well_formed?: fn
        {:error, %OAuthError{}, events} when is_list(events) -> true
        result -> token_result?(result)
      end,
      refusal: {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    }
  end

  # The resources the refreshed access token is for. Rotation resolved them:
  # the request's subset when it named one, else the full bound set.
  defp refresh_resources(context), do: context |> Map.get(:resource) |> List.wrap()

  defp rotate_refresh(%Request{config: config} = request, presented, requested, resource, binding) do
    opts =
      [client_id: token_client_id(request), issuer: config.issuer]
      # RFC 6749 §6 / RFC 8707 §2.2: a present `scope` or `resource` selects a
      # subset of the grant for this access token only (`rotated.context`); the
      # rotated refresh token keeps the full grant. Absent (`nil`), the access
      # token carries the full granted scope and resource set.
      |> put_optional_kw(:scope, requested)
      |> put_optional_kw(:resource, resource)
      # RFC 9449 §5: only public clients need their refresh token bound to the
      # DPoP proof key. A confidential client still presents and verifies a
      # proof (so its newly minted access token is sender-constrained), but its
      # authenticated client credentials protect the refresh token. Passing
      # that proof JKT into Attesto.RefreshToken for an unbound confidential
      # token would make rotation reject the proof as unexpected and prevent a
      # legitimate key rotation.
      |> put_optional_kw(:dpop_jkt, refresh_rotation_dpop_jkt(request, SenderConstraint.binding_jkt(binding)))
      |> put_optional_kw(:mtls_cert_thumbprint, refresh_certificate_thumbprint(request, binding))
      |> put_optional_kw(:attestation_jkt, refresh_attestation_jkt(request))
      |> Keyword.put(:rotation_grace_seconds, config.refresh_token_rotation_grace_seconds)
      # The configured TTL bounds inactivity; the core also caps successors
      # by the immutable deadline stored on a family issued with family_ttl.
      |> Keyword.put(:ttl, config.refresh_token_ttl)

    case RefreshToken.rotate(grant_store(config, :refresh_store), presented, opts) do
      {:ok, rotated} ->
        {:ok, rotated}

      {:error, :reuse_detected} ->
        note_detected_reuse(config)
        {:error, refresh_grant_error(:reuse_detected), [refresh_reuse_detected_event(request)]}

      # Attesto.RefreshToken uses this result only when its refresh-store
      # transition is known to have rolled back. The parent remains valid, so
      # expose a retryable OAuth response rather than collapsing it into
      # invalid_grant (which would tell a client to discard a usable token).
      # Keep the diagnostic fixed and secret-free: the store's internal reason
      # must never reach either logs or the wire.
      {:error, :temporarily_unavailable} ->
        Logger.error("refresh token rotation temporarily unavailable; retry the request")
        {:error, temporarily_unavailable_error()}

      {:error, reason} ->
        {:error, refresh_grant_error(reason)}
    end
  end

  # Only a `:refresh_completion` host can undo a family revocation performed
  # inside the continuation (by rolling back): the one reuse detection makes,
  # and the one a `:build_refresh_principal` denial makes. Record it so
  # `enforce_detected_reuse/2` can apply it again once the callback returns.
  defp note_detected_reuse(config) do
    if Config.refresh_completion_fun(config), do: Process.put(@refresh_reuse_detected_key, true)
    :ok
  end

  # ── Initial refresh-token issuance (RFC 6749 §4.1.4 / §6) ────────────────

  # RFC 6749 §6: an authorization-code grant MAY return a refresh token. It
  # is host policy whether to do so, so issuance is gated and only happens
  # when:
  #
  #   * a `:refresh_store` is configured (the persistence the refresh grant
  #     needs), and
  #   * the policy permits it: the host's `:issue_refresh_token?` callback
  #     returns `true` for this `(client, scope)`, OR - when the host does
  #     not supply that callback - the granted scope contains the
  #     `offline_access` scope (OIDC Core §11), the standard signal that the
  #     client asked for offline access.
  #
  # RFC 9449 §5 requires DPoP binding for refresh tokens issued to public
  # clients. Confidential clients authenticate at the token endpoint, so their
  # refresh token is bound to the authenticated client_id rather than to one
  # DPoP proof key. Their token request proof is still verified and binds the
  # newly minted access token, allowing the client to rotate its proof key.
  # RFC 8705 §4 likewise binds a public client's refresh token to the
  # certificate its access token is bound to. A request with neither issues an
  # unbound refresh token.
  # The plaintext token is added to the RFC 6749 §5.1 body; only its hash is
  # persisted (see `Attesto.RefreshToken`).
  # Pre-insert the refresh family for an approved device-code or CIBA grant
  # before consuming the polling record, so no concurrent `Revocation.revoke/2`
  # can slip between `delete_unconsumed/1` and `revoke_families/1`.
  #
  # Ordering against `Revocation.revoke/2` (which runs `delete_unconsumed` then
  # `revoke_families`):
  #
  #   * Revocation runs before `consume`: the approved grant is deleted,
  #     redemption fails with `invalid_grant`, and `with_preissued_refresh/3`
  #     revokes the pre-inserted family.
  #   * Revocation runs after `insert`: `revoke_families` finds and revokes the
  #     family; if revocation lands before the response returns, the post-mint
  #     liveness check refuses the token response too.
  defp prepare_polling_grant_refresh(request, kind, raw_code, {_token_type, binding} = sender, pending_claim) do
    case peek_approved_polling_grant(kind, request.config, raw_code, request, binding) do
      :skip ->
        {:ok, :none}

      {:ok, candidate_grant} ->
        prepare_candidate_polling_grant_refresh(request, kind, candidate_grant, sender, pending_claim)
    end
  end

  defp prepare_candidate_polling_grant_refresh(request, kind, candidate_grant, sender, pending_claim) do
    case authorize_polling_grant(request, candidate_grant, request.params) do
      {:ok, audience, scope} ->
        maybe_preissue_polling_refresh(request, kind, candidate_grant, audience, scope, sender)

      {:error, auth_error} ->
        with :ok <- SenderConstraint.commit_replay_claim(request.config, pending_claim) do
          {:error, auth_error}
        end
    end
  end

  defp peek_approved_polling_grant(kind, config, raw_code, request, binding) do
    hash = Attesto.Secret.hash(raw_code)

    record =
      case kind do
        :device_code -> Config.device_code_store(config).get(hash)
        :ciba -> Config.ciba_store(config).lookup(hash)
      end

    case record do
      {:ok, entry} -> build_approved_polling_grant(kind, entry, request, binding)
      _other -> :skip
    end
  end

  defp build_approved_polling_grant(
         kind,
         %{status: :approved, expires_at: expires_at, data: data} = entry,
         request,
         binding
       )
       when is_integer(expires_at) and is_map(data) do
    fields = extract_polling_grant_fields(entry, data)

    if approved_polling_grant_valid?(kind, expires_at, data, fields, request, binding) do
      {:ok, polling_grant_struct(kind, entry, fields)}
    else
      :skip
    end
  end

  defp build_approved_polling_grant(_kind, _entry, _request, _binding), do: :skip

  defp extract_polling_grant_fields(entry, data) do
    %{
      claims: Map.get(entry, :granted_claims) || %{},
      client_id: Map.get(data, :client_id),
      dpop_jkt: Map.get(data, :dpop_jkt),
      resource: Map.get(data, :resource, []),
      scope: Map.get(entry, :granted_scope) || Map.get(data, :scope, []),
      subject: Map.get(entry, :subject)
    }
  end

  defp approved_polling_grant_valid?(kind, expires_at, data, fields, request, binding) do
    expires_at > Attesto.NumericDate.now([]) and
      polling_delivery_allowed?(kind, data) and
      polling_client_matches?(fields.client_id, request) and
      polling_dpop_matches?(fields.dpop_jkt, binding) and
      polling_grant_payload_valid?(fields)
  end

  defp polling_delivery_allowed?(:ciba, data), do: Map.get(data, :delivery_mode) != :push
  defp polling_delivery_allowed?(_kind, _data), do: true

  defp polling_client_matches?(client_id, request) do
    non_empty_binary?(client_id) and client_id == token_client_id(request)
  end

  defp polling_dpop_matches?(nil, _binding), do: true

  defp polling_dpop_matches?(jkt, binding) when is_binary(jkt) and jkt != "" do
    SenderConstraint.binding_jkt(binding) == jkt
  end

  defp polling_dpop_matches?(_other, _binding), do: false

  defp polling_grant_payload_valid?(%{subject: subject, scope: scope, resource: resource, claims: claims}) do
    non_empty_binary?(subject) and string_list?(scope) and string_list?(resource) and is_map(claims)
  end

  defp non_empty_binary?(value), do: is_binary(value) and value != ""
  defp string_list?(value), do: is_list(value) and Enum.all?(value, &is_binary/1)

  defp polling_grant_struct(:device_code, _entry, fields) do
    %Grant{
      claims: fields.claims,
      client_id: fields.client_id,
      dpop_jkt: fields.dpop_jkt,
      resource: fields.resource,
      scope: fields.scope,
      subject: fields.subject
    }
  end

  defp polling_grant_struct(:ciba, entry, fields) do
    %Attesto.CIBA.Grant{
      acr: Map.get(entry, :acr),
      auth_time: Map.get(entry, :auth_time),
      claims: fields.claims,
      client_id: fields.client_id,
      dpop_jkt: fields.dpop_jkt,
      resource: fields.resource,
      scope: fields.scope,
      subject: fields.subject
    }
  end

  defp authorize_polling_grant(%Request{config: config, client: client}, grant, params) do
    with {:ok, audience} <- resolve_code_resource(grant, params),
         {:ok, scope} <- authorize_scope(config, client, grant.scope, audience),
         :ok <- require_granted_scope_within_ceiling(scope, grant.scope) do
      {:ok, audience, scope}
    end
  end

  defp maybe_preissue_polling_refresh(request, kind, candidate_grant, audience, scope, sender) do
    %{config: config, client: client} = request
    refresh_store = grant_store(config, :refresh_store)

    if refresh_store && issue_refresh_token?(config, client, scope) do
      preissue_polling_refresh(request, kind, candidate_grant, audience, scope, sender, refresh_store)
    else
      {:ok, {:prepared_no_refresh, candidate_grant, audience, scope}}
    end
  end

  defp preissue_polling_refresh(request, kind, candidate_grant, audience, scope, sender, refresh_store) do
    %{config: config} = request
    {grant_type, refresh_grant} = polling_refresh_source(kind, candidate_grant)
    context = initial_refresh_context(request, refresh_grant, scope, refresh_grant.resource, sender, grant_type)

    refresh_store
    |> RefreshToken.issue(context,
      ttl: config.refresh_token_ttl,
      family_ttl: config.refresh_token_max_lifetime
    )
    |> handle_preissued_polling_refresh(candidate_grant, audience, scope, refresh_store)
  end

  defp polling_refresh_source(:device_code, candidate_grant), do: {"device_code", candidate_grant}
  defp polling_refresh_source(:ciba, candidate_grant), do: {"ciba", ciba_refresh_grant(candidate_grant)}

  defp handle_preissued_polling_refresh(
         {:ok, %{token: token, family_id: family_id} = refresh},
         candidate_grant,
         audience,
         scope,
         refresh_store
       )
       when is_binary(token) and token != "" and is_binary(family_id) and family_id != "" do
    {:ok, {:prepared_refresh, candidate_grant, audience, scope, refresh_store, refresh}}
  end

  defp handle_preissued_polling_refresh({:error, reason}, _candidate_grant, _audience, _scope, _refresh_store) do
    Logger.error("refresh token issuance failed", reason: LogMetadata.term(reason))
    {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
  end

  defp handle_preissued_polling_refresh({:ok, _invalid_result}, _candidate_grant, _audience, _scope, _refresh_store) do
    Logger.error("refresh token issuance returned an invalid result")
    {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
  end

  defp with_preissued_refresh(
         {:prepared_refresh, _candidate, _audience, _scope, refresh_store, refresh},
         grant_error,
         fun
       ) do
    case fun.() do
      {:ok, response, events} ->
        verify_preissued_refresh_active(refresh_store, refresh, response, events, grant_error)

      other ->
        revoke_preissued_refresh_family(refresh_store, refresh.family_id)
        other
    end
  rescue
    exception ->
      revoke_preissued_refresh_family(refresh_store, refresh.family_id)
      reraise exception, __STACKTRACE__
  catch
    kind, reason ->
      revoke_preissued_refresh_family(refresh_store, refresh.family_id)
      :erlang.raise(kind, reason, __STACKTRACE__)
  end

  defp with_preissued_refresh(_prepared, _grant_error, fun), do: fun.()

  defp verify_preissued_refresh_active(refresh_store, refresh, response, events, grant_error) do
    case refresh_store.get(Attesto.Secret.hash(refresh.token)) do
      {:ok, _record} ->
        {:ok, response, events}

      :error ->
        {:error, grant_error}

      _unexpected ->
        revoke_preissued_refresh_family(refresh_store, refresh.family_id)
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  defp revoke_preissued_refresh_family(refresh_store, family_id) do
    _ = refresh_store.revoke_family(family_id)
    :ok
  end

  defp resolve_polling_grant_authorization(
         _request,
         grant,
         {:prepared_refresh, candidate, audience, scope, _store, _refresh},
         grant_error
       ) do
    if grant == candidate, do: {:ok, audience, scope}, else: {:error, grant_error}
  end

  defp resolve_polling_grant_authorization(
         request,
         grant,
         {:prepared_no_refresh, candidate, audience, scope},
         _grant_error
       ) do
    if grant == candidate, do: {:ok, audience, scope}, else: authorize_polling_grant(request, grant, request.params)
  end

  defp resolve_polling_grant_authorization(request, grant, :none, _grant_error) do
    authorize_polling_grant(request, grant, request.params)
  end

  defp complete_polling_grant_refresh(
         request,
         grant,
         scope,
         {token_type, binding},
         response,
         events,
         grant_type,
         {:prepared_refresh, _candidate, _audience, _scope, _refresh_store, refresh}
       ) do
    response = put_refresh_response(response, refresh, request.config)
    issued = refresh_issued_event(request, grant.subject, scope, grant_type, token_type, binding)
    {:ok, response, events ++ [issued]}
  end

  defp complete_polling_grant_refresh(
         _request,
         _grant,
         _scope,
         _sender,
         response,
         events,
         _grant_type,
         {:prepared_no_refresh, _candidate, _audience, _prepared_scope}
       ) do
    {:ok, response, events}
  end

  defp complete_polling_grant_refresh(request, grant, scope, {token_type, binding}, response, events, grant_type, :none) do
    maybe_issue_refresh_token(request, grant, scope, token_type, binding, response, events, grant_type)
  end

  defp maybe_issue_refresh_token(request, grant, scope, token_type, binding, response, events, grant_type) do
    %{config: config, client: client} = request

    if refresh_store = grant_store(config, :refresh_store) do
      if issue_refresh_token?(config, client, scope) do
        issue_initial_refresh_token(
          request,
          grant,
          scope,
          {token_type, binding},
          refresh_store,
          response,
          events,
          grant_type
        )
      else
        {:ok, response, events}
      end
    else
      {:ok, response, events}
    end
  end

  defp issue_authorization_code_refresh_token(
         request,
         code,
         grant,
         scope,
         resource,
         {token_type, binding} = sender,
         response,
         events
       ) do
    %{config: config} = request
    refresh_store = grant_store(config, :refresh_store)
    code_store = grant_store(config, :code_store)

    context = initial_refresh_context(request, grant, scope, resource, sender, "authorization_code")

    # The composition API finalizes the code as part of successful issuance.
    # Record the minted access JTI first so finalization can revoke it if the
    # claim was revoked or disappeared during issuance.
    :ok = record_code_access_token_by_code(config, response, Attesto.Secret.hash(code))

    case AuthorizationCode.issue_refresh_and_finalize(
           code_store,
           code,
           grant,
           refresh_store,
           context,
           ttl: config.refresh_token_ttl,
           family_ttl: config.refresh_token_max_lifetime
         ) do
      {:ok, %{token: _token, family_id: _family_id} = refresh} ->
        response = put_refresh_response(response, refresh, config)
        issued = refresh_issued_event(request, grant.subject, scope, "authorization_code", token_type, binding)
        {:ok, response, events ++ [issued]}

      {:error, :invalid_grant} ->
        {:error, authorization_code_error(:invalid_finalize)}

      {:error, reason} ->
        # Issuance is a server/config fault, not a client error; do not leak
        # detail, and do not hand back an access token whose advertised
        # offline access we then failed to provide.
        Logger.error("refresh token issuance failed", reason: LogMetadata.term(reason))
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  defp initial_refresh_context(request, grant, scope, resource, sender, grant_type) do
    %{config: config} = request
    {_token_type, binding} = sender

    %{subject: grant.subject, scope: scope, resource: resource, issuer: config.issuer}
    |> MapParams.put_optional(:client_id, token_client_id(request))
    |> MapParams.put_optional(:acr, valid_acr(Map.get(grant.claims, "acr")))
    |> MapParams.put_optional(:auth_time, valid_auth_time(Map.get(grant.claims, "auth_time")))
    |> MapParams.put_optional(:dpop_jkt, refresh_context_dpop_jkt(request, grant, binding))
    |> MapParams.put_optional(:mtls_cert_thumbprint, refresh_certificate_thumbprint(request, binding))
    |> MapParams.put_optional(:attestation_jkt, refresh_attestation_jkt(request))
    |> put_refresh_session_id(grant)
    |> put_refresh_requested_claims(grant)
    |> put_refresh_credential_authorization(request, grant, scope)
    |> put_refresh_grant_provenance(config, grant_type, Map.get(grant, :family_id))
  end

  # The request's authenticated method is the authoritative public/confidential
  # discriminator at this stage. Do not infer it from the client identifier or
  # the opaque host client value: a confidential client may use private_key_jwt
  # and may legitimately rotate the DPoP key between refresh requests.
  defp refresh_context_dpop_jkt(%Request{client_auth_method: :none}, _grant, binding),
    do: SenderConstraint.binding_jkt(binding)

  defp refresh_context_dpop_jkt(%Request{}, _grant, _binding), do: nil

  defp refresh_rotation_dpop_jkt(%Request{client_auth_method: :none}, jkt), do: jkt

  # Confidential refresh tokens are client-bound rather than proof-key-bound.
  # The proof was still verified above and is used to bind the new access token.
  defp refresh_rotation_dpop_jkt(%Request{}, _jkt), do: nil

  # RFC 8705 §4: a public client's refresh token is bound to the certificate its
  # access token is bound to. A confidential client's is bound to the
  # authenticated client, so it may replace its certificate.
  defp refresh_certificate_thumbprint(%Request{client_auth_method: :none}, binding),
    do: SenderConstraint.binding_cert_thumbprint(binding)

  defp refresh_certificate_thumbprint(%Request{}, _binding), do: nil

  # Draft attestation client authentication §10.3 binds refresh families to the
  # attested Client Instance Key, independently of the optional DPoP proof key.
  defp refresh_attestation_jkt(%Request{client_auth_method: :attest_jwt_client_auth, attestation_jkt: jkt}), do: jkt
  defp refresh_attestation_jkt(%Request{}), do: nil

  defp issue_initial_refresh_token(request, grant, scope, sender, refresh_store, response, events, grant_type) do
    # RFC 8707: carry the code's bound resource set onto the initial refresh
    # token so a refreshed access token stays audienced to the same resources.
    # RFC 9470: seed the original acr/auth_time (from the code's claims) onto the
    # refresh family so refreshes preserve the real authentication event.
    %{config: config} = request
    context = initial_refresh_context(request, grant, scope, grant.resource, sender, grant_type)
    {token_type, binding} = sender

    # `Attesto.RefreshToken.issue/3` owns the initial family identifier. The
    # authorization code's family remains in the opaque context only as the
    # provenance value used by the optional public grant-ID claim.
    case RefreshToken.issue(refresh_store, context,
           ttl: config.refresh_token_ttl,
           family_ttl: config.refresh_token_max_lifetime
         ) do
      {:ok, %{token: token, family_id: family_id} = refresh}
      when is_binary(token) and token != "" and is_binary(family_id) and family_id != "" ->
        response = put_refresh_response(response, refresh, config)
        issued = refresh_issued_event(request, grant.subject, scope, grant_type, token_type, binding)
        {:ok, response, events ++ [issued]}

      {:error, reason} ->
        # Issuance is a server/config fault, not a client error; do not leak
        # detail, and do not hand back an access token whose advertised
        # offline access we then failed to provide.
        Logger.error("refresh token issuance failed", reason: LogMetadata.term(reason))
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}

      {:ok, _invalid_result} ->
        Logger.error("refresh token issuance returned an invalid result")
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  defp put_refresh_response(response, refresh, config) do
    response = Map.put(response, :refresh_token, refresh.token)

    if config.refresh_token_expiration_metadata do
      # This is the issued credential's remaining lifetime, including any
      # family cap. Grant authorization expiry is a separate host policy.
      Map.put(response, :refresh_token_timeout, max(refresh.expires_at - Attesto.NumericDate.now([]), 0))
    else
      response
    end
  end

  # The issuance gate. Prefer the host's `:issue_refresh_token?` callback;
  # when it is not supplied, fall back to the OIDC `offline_access` scope
  # signal. Read defensively so a host that wires neither simply never gets
  # an initial refresh token (fail-closed: no token rather than a crash).
  defp issue_refresh_token?(config, client, scope) do
    case Callback.config_callback(config, :issue_refresh_token?) do
      nil -> @offline_access_scope in scope
      callback -> Callback.invoke_boolean(callback, [host_client(client), scope], false, :issue_refresh_token?)
    end
  end

  # ── ID Token issuance (OpenID Connect Core §3.1.3.3) ─────────────────────

  # OIDC Core §3.1.3.3: the token response from an OpenID Connect
  # Authentication Request carries an ID Token in addition to the access
  # token. The trigger is the granted scope containing the `openid` scope
  # value (OIDC Core §3.1.2.1); a non-openid authorization-code grant is a
  # plain OAuth 2.0 response (access token only) and is left untouched.
  defp maybe_mint_id_token(%Request{} = request, grant, scope, code, response) do
    if @openid_scope in scope do
      mint_id_token(request, grant, scope, code, response)
    else
      {:ok, response}
    end
  end

  # The ID Token's `aud` is the exact OAuth `client_id` authenticated for this
  # token request (OIDC Core §2). Use the same immutable snapshot as the access
  # token and state redemption so a mutable host callback cannot split one
  # response across two client identities.
  defp mint_id_token(%Request{config: config, client: client} = request, grant, scope, code, response) do
    case token_client_id(request) do
      client_id when is_binary(client_id) and client_id != "" ->
        opts = config |> id_token_opts(client, grant, scope, code, response) |> put_id_token_policy(config, client_id)

        case mint_client_id_token(config, client, grant.subject, client_id, opts) do
          {:ok, id_token} ->
            maybe_record_logout_session(config, client, grant, client_id)
            {:ok, Map.put(response, :id_token, id_token)}

          {:error, reason} ->
            # Minting is a server/config fault, not a client error; do not
            # leak detail, and do not hand back an access token whose OpenID
            # Connect contract (an ID Token) we then failed to satisfy.
            Logger.error("id token mint failed", reason: LogMetadata.term(reason))
            {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
        end

      _ ->
        Logger.error("id token mint failed: missing client_id")
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  # OIDC Core §8: the ID Token's `sub` is the identifier this client is shown
  # for the resource owner, the host subject for a `public` client and the
  # derived value for a `pairwise` one. A client that is pairwise but has no
  # usable sector identifier gets no ID Token; the host subject is never used
  # as a fallback.
  defp mint_client_id_token(config, client, subject, client_id, opts) do
    case SubjectIdentifier.for_client(config, client, subject) do
      {:ok, sub} -> IDToken.mint(attesto_config(config), sub, client_id, opts)
      {:error, reason} -> {:error, {:subject_identifier, reason}}
    end
  end

  # OIDC Back-Channel Logout 1.0 §2 / Front-Channel Logout 1.0 §3: record that
  # this Relying Party now holds a session for the subject, so the end-session
  # endpoint can later POST it a `logout_token` and/or render its
  # `frontchannel_logout_uri` in an iframe on the logout page. Recorded only
  # when logout is wired (store present), the session carries a `sid`, and the
  # client registered at least one logout URI — a plain (non-logout-capable) RP
  # records nothing. Idempotent on `(sid, client_id)`, so a refresh re-mint
  # refreshes the row rather than duplicating it. Best-effort: a store failure
  # never blocks token issuance (the session is simply not logout-reachable),
  # so it is logged and swallowed.
  defp maybe_record_logout_session(config, client, grant, client_id) do
    with true <- Config.logout_enabled?(config),
         store when not is_nil(store) <- Config.logout_session_store(config),
         sid when is_binary(sid) and sid != "" <- id_token_claim(grant.claims, "sid") do
      bc_uri = Config.client_backchannel_logout_uri(config, host_client(client))
      fc_uri = Config.client_frontchannel_logout_uri(config, host_client(client))
      maybe_store_logout_session(config, store, client, grant, client_id, sid, bc_uri, fc_uri)
    else
      _ -> :ok
    end
  rescue
    _exception ->
      Logger.warning("logout session record failed")
      :ok
  end

  defp maybe_store_logout_session(config, store, client, grant, client_id, sid, bc_uri, fc_uri)
       when is_binary(bc_uri) or is_binary(fc_uri) do
    now = System.system_time(:second)

    record = %{
      sid: sid,
      subject: grant.subject,
      client_id: client_id,
      backchannel_logout_uri: bc_uri,
      session_required: Config.client_backchannel_logout_session_required(config, host_client(client)),
      frontchannel_logout_uri: fc_uri,
      frontchannel_session_required: Config.client_frontchannel_logout_session_required(config, host_client(client)),
      expires_at: now + Config.logout_session_ttl_seconds(config)
    }

    case store.record(record) do
      :ok -> :ok
      _invalid -> Logger.warning("logout session record failed: store violated its return contract")
    end
  end

  defp maybe_store_logout_session(_config, _store, _client, _grant, _client_id, _sid, _bc_uri, _fc_uri), do: :ok

  # OIDC Core §3.1.3.6 / §3.3.2.11: bind the ID Token to the artifacts of this
  # exchange. The `nonce` from the Authentication Request (OIDC Core §3.1.3.7
  # item 11) and the optional `auth_time`/`acr`/`amr` (OIDC Core §2) ride in
  # the authorization code's `claims`, carried verbatim from the authorization
  # endpoint by `Attesto.AuthorizationCode`. `at_hash` is computed from the
  # access token just minted and `c_hash` from the redeemed code.
  defp id_token_opts(config, client, grant, scope, code, response) do
    # `Attesto.AuthorizationCode` always materialises `:claims` as a map
    # (defaulting to `%{}` at construction), so it is read directly here.
    claims = grant.claims

    [access_token: response.access_token, code: code]
    |> put_optional_kw(:nonce, id_token_claim(claims, "nonce"))
    |> put_optional_kw(:auth_time, id_token_claim(claims, "auth_time"))
    |> put_optional_kw(:acr, id_token_claim(claims, "acr"))
    |> put_optional_kw(:amr, id_token_claim(claims, "amr"))
    # OIDC Back-Channel Logout 1.0 §2.1: stamp the session id the authorization
    # endpoint recorded, so a later logout token can target this session.
    |> put_optional_kw(:sid, id_token_claim(claims, "sid"))
    # OIDC Core §5.4/§5.5: host userinfo / claims-param-requested claims ride
    # in as `Attesto.IDToken.mint/4`'s `:extra_claims`, where the protocol
    # claims stay authoritative (a collision is rejected, never shadowed).
    |> put_optional_kw(:extra_claims, id_token_extra_claims(config, client, grant, scope))
  end

  # Host ID Token policy shared by every mint site: `:id_token_ttl` becomes the
  # `exp` distance, and `id_token_azp: :always` stamps `azp` with the client the
  # ID Token is issued to (OIDC Core §2; `Attesto.IDToken.mint/4` checks that it
  # equals the audience client).
  defp put_id_token_policy(opts, %Config{} = config, client_id) do
    opts = Keyword.put(opts, :lifetime, config.id_token_ttl)

    case config.id_token_azp do
      :always -> Keyword.put(opts, :azp, client_id)
      :never -> opts
    end
  end

  # OIDC Core §5.4 / §5.5: the additional identity claims an ID Token may
  # carry (e.g. `email`, `name`) are the host's to source - this library knows
  # no user store. The host's `:build_id_token_claims` callback is given the
  # client, the authenticated `subject`, the granted `scope`, and the OIDC
  # `claims` request parameter the authorization endpoint stashed on the code
  # (OIDC Core §5.5, the claims-param-requested claims), and returns a map of
  # extra claims. They ride into `Attesto.IDToken.mint/4` via its `:claims`
  # option, where the standard claims (`iss`/`sub`/`aud`/...) always win, so
  # the host cannot forge protocol claims. Read defensively: a host that wires
  # no callback adds no extra claims (`nil` -> the `:claims` option is dropped
  # by `put_optional_kw/3`), and a callback that does not return a non-empty
  # map is treated the same (fail-closed: no claims rather than a crash or a
  # malformed token).
  defp id_token_extra_claims(config, client, grant, scope) do
    case Config.build_id_token_claims_fun(config) do
      nil ->
        nil

      callback ->
        requested = id_token_claim(grant.claims, "claims")

        case invoke(callback, [host_client(client), grant.subject, scope, requested]) do
          map when is_map(map) and map_size(map) > 0 -> map
          _ -> nil
        end
    end
  end

  # The authorization code's `claims` is an opaque host map; read each OIDC
  # value under both its string and atom key so a host that stashed it either
  # way is honoured, and treat anything absent as `nil` (the option is then
  # simply not passed to `Attesto.IDToken.mint/4`).
  defp id_token_claim(claims, key) do
    Map.get(claims, key) || Map.get(claims, String.to_existing_atom(key))
  rescue
    ArgumentError -> Map.get(claims, key)
  end

  # ── Scope (RFC 6749 §3.3) ────────────────────────────────────────────────

  # RFC 6749 §3.3: the `scope` parameter is a space-delimited, case-sensitive
  # list of scope tokens. Splitting is pure framing; what the resulting list is
  # allowed to grant is decided by the host's `:authorize_scope` callback.
  defp parse_requested_scope(params) do
    case params["scope"] do
      value when is_binary(value) and value != "" -> String.split(value, " ", trim: true)
      _ -> []
    end
  end

  defp require_subject_token_type(params) do
    case params["subject_token_type"] do
      @subject_token_type_access_token ->
        :ok

      nil ->
        {:error, error(@error_invalid_request, "subject_token_type is required", reason: :missing_parameter)}

      _ ->
        {:error,
         error(@error_invalid_request, "subject_token_type is unsupported", reason: :subject_token_type_unsupported)}
    end
  end

  defp verify_subject_token(config, token, binding) do
    opts =
      case binding do
        value when value in [nil, :none] -> subject_token_verify_opts(config)
        {:dpop, jkt} -> subject_token_verify_opts(config, dpop_jkt: jkt)
        {:mtls, thumb} -> subject_token_verify_opts(config, mtls_cert_thumbprint: thumb)
      end

    with {:ok, claims} <- Attesto.Token.verify(attesto_config(config), token, opts),
         false <- ProtectedResource.access_token_revoked?(config, claims) do
      {:ok, claims}
    else
      true -> {:error, :revoked}
      error -> error
    end
  end

  defp subject_token_verify_opts(config, binding_opts \\ []) do
    [expected_typ: "access", trusted_audiences: ResourceAudiencePolicy.resolver(config)] ++
      SubjectIdentifier.verify_opts(config) ++ binding_opts
  end

  defp requested_exchange_scope(params, claims) do
    case parse_requested_scope(params) do
      [] -> subject_token_scope(claims)
      scopes -> scopes
    end
  end

  # RFC 8693 §2.1: the issued token's scope must be within the subject token's
  # authorization. The host `:authorize_scope` callback never sees the subject
  # token, so it cannot enforce this - the library must, before delegating. Any
  # requested scope not present in the subject token's scope fails the exchange
  # (`invalid_scope`), so an exchange can only carry forward or narrow scope.
  defp require_scope_within_subject_token(requested, claims) do
    case requested -- subject_token_scope(claims) do
      [] ->
        :ok

      _exceeded ->
        {:error, error(@error_invalid_scope, "requested scope exceeds the subject token", reason: :scope_exceeds_grant)}
    end
  end

  # RFC 8693 §2.1 + RFC 8707: token exchange MUST NOT carry authority the
  # subject token lacks. An explicit `resource` is validated and authorized for
  # the exchanger, then ceilinged to the subject token's `aud`. When the request
  # omits `resource`, inherit the full subject audience and re-authorize every
  # member for the exchanger. This mirrors omitted `scope` and refresh behavior
  # and, critically, never lets an absent parameter turn a resource-confined
  # subject token into one for `config.audience`.
  defp exchange_resource_audience(config, client, params, claims) do
    with {:ok, requested} <- validate_resource_param(params),
         effective = if(requested == [], do: List.wrap(Map.get(claims, "aud")), else: requested),
         {:ok, authorized} <- authorize_resources(config, client, effective),
         :ok <- require_resource_within_subject_token(authorized, claims) do
      {:ok, authorized}
    end
  end

  defp require_resource_within_subject_token(requested, claims) do
    subject_aud = List.wrap(Map.get(claims, "aud"))

    if Enum.all?(requested, &(&1 in subject_aud)),
      do: :ok,
      else:
        {:error,
         error(@error_invalid_target, "requested resource exceeds the subject token's audience",
           reason: :resource_exceeds_grant
         )}
  end

  defp subject_token_scope(claims) do
    Attesto.ResourceContext.scopes(claims)
  end

  # RFC 6749 §3.3: scope resolution is host policy. The documented
  # `:authorize_scope` callback takes the client and the requested scope and
  # returns the granted scope or `{:error, :invalid_scope}` (RFC 6749 §5.2).
  #
  # `resources` is the RFC 8707 resource list the grant resolved to, so a
  # three-argument policy sees at this endpoint what it saw at the
  # authorization endpoint. The decision itself is `ScopeAuthorization`'s.
  defp authorize_scope(config, client, requested, resources) do
    # The OID4VCI pre-authorized grant presents its authorized scopes as one
    # joined value at the dispatch boundary; callbacks retain the established
    # list-of-scope-values contract.
    requested = if is_binary(requested), do: String.split(requested, " ", trim: true), else: requested

    case ScopeAuthorization.authorize(config, client, requested, resources) do
      {:ok, scope} ->
        {:ok, scope}

      {:error, :invalid_scope} ->
        {:error, error(@error_invalid_scope, "scope not permitted", reason: :scope_not_allowed)}

      {:error, :invalid_target} ->
        {:error,
         error(@error_invalid_target, "scope not permitted for the requested resource", reason: :resource_not_allowed)}
    end
  end

  # ── Token minting (Attesto.Token) ────────────────────────────────────────

  # `mint_extra_opts` is appended to the sender-constraint mint opts; today it
  # carries only the RFC 8707 `:audience` override (jwt-bearer grant), so the
  # `aud` of any other grant's token is unaffected.
  defp mint(
         %Request{config: config, client: client} = request,
         subject,
         scope,
         token_type,
         binding,
         extra_claims,
         mint_extra_opts
       ) do
    case build_principal(config, client, subject, scope) do
      {:ok, principal} ->
        mint_principal(request, principal, token_type, binding, extra_claims, mint_extra_opts)

      {:error, reason} ->
        # A mint failure here is a server/config fault, not a client error;
        # surface it as RFC 6749 §5.2 invalid_request rather than leak detail.
        Logger.error("token mint failed", reason: LogMetadata.term(reason))
        {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
    end
  end

  defp mint_principal(%Request{config: config} = request, principal, token_type, binding, extra_claims, mint_extra_opts) do
    principal = merge_principal_claims(config, principal, extra_claims)

    with {:ok, principal} <- put_access_token_client_id(principal, token_client_id(request)),
         {:ok, pairwise_opts} <- pairwise_mint_opts(request),
         {:ok, minted} <-
           Attesto.Token.mint(
             attesto_config(config),
             principal,
             SenderConstraint.mint_opts(binding) ++ pairwise_opts ++ mint_extra_opts
           ) do
      {:ok,
       %{
         access_token: minted.access_token,
         token_type: token_type,
         expires_in: minted.expires_in,
         scope: minted.scope
       }}
    else
      {:error, reason} -> mint_failure("token mint failed", reason)
    end
  end

  # A refresh-specific principal callback can re-read live host state using the
  # stable grant identifiers. Its successful return is minted directly, so a
  # check cannot authorize one tenant/session and then have `build_principal/3`
  # reconstruct claims from different mutable state. The core rotation comes
  # first because it alone validates every credential binding atomically.
  defp mint_refresh(
         %Request{config: config, client: client} = request,
         rotated,
         scope,
         token_type,
         binding,
         extra_claims,
         mint_extra_opts
       ) do
    case Config.build_refresh_principal_fun(config) do
      nil ->
        mint(
          request,
          rotated.context.subject,
          scope,
          token_type,
          binding,
          extra_claims,
          mint_extra_opts
        )

      callback ->
        context = refresh_principal_context(request, rotated, scope)

        case Callback.invoke(callback, [host_client(client), context]) do
          %{} = principal ->
            mint_principal(request, principal, token_type, binding, extra_claims, mint_extra_opts)

          {:error, :invalid_grant} ->
            revoke_denied_refresh_family!(config, rotated.family_id)
            {:error, grant_error(:invalid_grant, :refresh_token_principal_denied)}

          _unexpected ->
            raise RuntimeError,
                  "AttestoPhoenix.Config :build_refresh_principal callback violated its return contract"
        end
    end
  end

  defp refresh_principal_context(request, rotated, scope) do
    persisted = rotated.context

    %{
      subject: persisted.subject,
      client_id: token_client_id(request),
      issuer: persisted.issuer,
      scope: scope,
      resource: persisted.resource,
      family_id: rotated.family_id,
      generation: rotated.generation,
      acr: Map.get(persisted, :acr),
      auth_time: Map.get(persisted, :auth_time),
      session_id: refresh_session_id(persisted)
    }
  end

  defp refresh_session_id(context) do
    context
    |> Map.get(:claims, %{})
    |> Map.get(@refresh_session_id_claim)
    |> case do
      session_id when is_binary(session_id) and session_id != "" -> session_id
      _absent_or_invalid -> nil
    end
  end

  defp revoke_denied_refresh_family!(config, family_id) do
    # Like detected reuse, this revocation must outlive a `:refresh_completion`
    # host that rolls its transaction back.
    note_detected_reuse(config)
    store = grant_store(config, :refresh_store)

    if function_exported?(store, :revoke_family, 1) do
      case store.revoke_family(family_id) do
        :ok -> :ok
        _unexpected -> raise RuntimeError, "refresh store revoke_family/1 violated its return contract"
      end
    else
      raise RuntimeError, "refresh store does not support family revocation"
    end
  end

  defp record_code_access_token_by_code(config, response, code_hash) do
    store = grant_store(config, :code_store)
    Attesto.CodeStore.validate!(store)
    record_minted_access_token_for_code!(store, response.access_token, code_hash)
  end

  defp record_code_access_token(config, _grant, response, code) do
    record_code_access_token_by_code(config, response, Attesto.Secret.hash(code))
  end

  defp record_minted_access_token_for_code!(store, access_token, code_hash) do
    with {:ok, %{"jti" => jti, "exp" => exp}} <- decode_access_token_claims(access_token),
         true <- is_binary(jti) and jti != "" and is_integer(exp) do
      :ok = store.record_access_token_for_code(code_hash, jti, exp)
    else
      _invalid_minted_token ->
        raise RuntimeError, "minted access token lacks the claims required for code-reuse revocation"
    end
  end

  # Link an access token minted after redemption to its refresh family, so that
  # revoking the family after authorization-code reuse revokes it too (OAuth 2.0
  # Security BCP §4.13; RFC 6749 §4.1.2 asks for every token issued from the
  # code). A code store without the optional callbacks keeps the earlier
  # behaviour, which revoked only the token minted at redemption.
  defp link_family_access_token(config, family_id, access_token) when is_binary(family_id) and family_id != "",
    do: link_access_token(config, :record_family_access_token, family_id, access_token)

  defp link_family_access_token(_config, _family_id, _access_token), do: :ok

  defp link_derived_access_token(config, parent_jti, access_token) when is_binary(parent_jti) and parent_jti != "",
    do: link_access_token(config, :record_derived_access_token, parent_jti, access_token)

  defp link_derived_access_token(_config, _parent_jti, _access_token), do: :ok

  defp link_access_token(config, callback, parent, access_token) do
    store = grant_store(config, :code_store)

    with true <- is_atom(store) and not is_nil(store) and Code.ensure_loaded?(store),
         true <- function_exported?(store, callback, 3),
         {:ok, %{"jti" => jti, "exp" => exp}} when is_binary(jti) and jti != "" and is_integer(exp) <-
           decode_access_token_claims(access_token) do
      :ok = apply(store, callback, [parent, jti, exp])
    end

    :ok
  end

  defp decode_access_token_claims(token) when is_binary(token) do
    case JWS.peek_json(token, :payload) do
      {:ok, claims} -> {:ok, claims}
      _ -> :error
    end
  end

  defp mint_exchanged_token(%Request{config: config} = request, claims, scope, token_type, binding, audience) do
    attesto_config = attesto_config(config)
    kind_claim = attesto_config.principal_kind_claim
    now = Attesto.NumericDate.now([])

    with {:ok, authenticated_client_id} <- require_token_client_id(request),
         {:ok, lifetime} <- remaining_subject_lifetime(claims, now),
         {:ok, pairwise_opts} <- pairwise_mint_opts(request),
         principal = %{
           kind: Map.get(claims, kind_claim),
           sub: Map.get(claims, "sub"),
           scopes: scope,
           claims:
             claims
             |> exchange_extra_claims(kind_claim, config)
             |> Map.merge(exchange_authorization_grant_id_claims(config, claims))
             |> Map.put("act", exchange_actor(claims, authenticated_client_id))
             |> Map.put("client_id", authenticated_client_id)
         },
         {:ok, minted} <-
           Attesto.Token.mint(
             attesto_config,
             principal,
             SenderConstraint.mint_opts(binding) ++
               pairwise_opts ++ audience_opts(audience) ++ [now: now, lifetime: lifetime]
           ),
         :ok <- link_derived_access_token(config, Map.get(claims, "jti"), minted.access_token) do
      {:ok,
       %{
         access_token: minted.access_token,
         token_type: token_type,
         expires_in: minted.expires_in,
         scope: minted.scope
       }}
    else
      {:error, reason} -> mint_failure("token exchange mint failed", reason)
    end
  end

  defp remaining_subject_lifetime(%{"exp" => exp}, now) when is_integer(exp) and exp > now, do: {:ok, exp - now}
  defp remaining_subject_lifetime(_claims, _now), do: {:error, :invalid_subject_token_lifetime}

  defp require_identity_chaining_requested_type(config, requested_type) do
    opts = Config.identity_chaining(config)

    if Config.identity_chaining_enabled?(config) and
         is_binary(requested_type) and
         requested_type in Keyword.get(opts, :requested_token_types, []) do
      :ok
    else
      {:error,
       error(@error_invalid_request, "requested_token_type is unsupported", reason: :requested_token_type_unsupported)}
    end
  end

  defp require_subject_claim(%{"sub" => sub}) when is_binary(sub) and sub != "", do: {:ok, sub}
  defp require_subject_claim(_claims), do: {:error, :invalid_subject_token}

  defp resolve_identity_chaining_target(config, client, params, claims) do
    chaining_opts = Config.identity_chaining(config)

    with {:ok, resources} <- validate_resource_param(params),
         {:ok, audience_param} <- validate_chaining_audience_param(params),
         {:ok, target_as, resource_claim} <- pick_chaining_target(audience_param, resources),
         {:ok, approved_target} <- authorize_chaining_target(chaining_opts, client, target_as, resources, claims) do
      {:ok, {approved_target, resource_claim}}
    end
  end

  defp validate_chaining_audience_param(%{"audience" => audience}) when is_binary(audience) and audience != "",
    do: {:ok, audience}

  defp validate_chaining_audience_param(%{"audience" => _}),
    do: {:error, error(@error_invalid_target, "audience must be a non-empty string", reason: :resource_invalid)}

  defp validate_chaining_audience_param(_params), do: {:ok, nil}

  defp pick_chaining_target(audience, resources) when is_binary(audience) do
    resource_claim = if resources != [] and resources != [audience], do: resources
    {:ok, audience, resource_claim}
  end

  defp pick_chaining_target(nil, [single]), do: {:ok, single, nil}

  defp pick_chaining_target(nil, _resources) do
    {:error, error(@error_invalid_target, "target audience or resource is required", reason: :resource_invalid)}
  end

  defp authorize_chaining_target(chaining_opts, client, target_as, resources, claims) do
    allowed = Keyword.get(chaining_opts, :allowed_audiences, [])
    callback = Keyword.get(chaining_opts, :authorize_target)

    with :ok <- check_allowed_chaining_audience(allowed, target_as) do
      invoke_chaining_target_callback(callback, client, target_as, resources, claims)
    end
  end

  defp invoke_chaining_target_callback(nil, _client, target_as, _resources, _claims), do: {:ok, target_as}

  defp invoke_chaining_target_callback(fun, client, target_as, resources, claims) do
    case Callback.invoke(fun, [host_client(client), target_as, resources, claims]) do
      :ok ->
        {:ok, target_as}

      {:ok, approved} when is_binary(approved) and approved != "" ->
        {:ok, approved}

      _ ->
        {:error,
         error(@error_invalid_target, "target authorization server is not permitted", reason: :resource_not_allowed)}
    end
  end

  defp check_allowed_chaining_audience([], _target_as), do: :ok

  defp check_allowed_chaining_audience(allowed, target_as) do
    if target_as in allowed,
      do: :ok,
      else:
        {:error,
         error(@error_invalid_target, "target authorization server is not permitted", reason: :resource_not_allowed)}
  end

  defp identity_chaining_target_request?(config, params) do
    if Config.identity_chaining_enabled?(config) do
      chaining_opts = Config.identity_chaining(config)
      allowed = Keyword.get(chaining_opts, :allowed_audiences, [])

      Map.get(params, "audience") in allowed or
        case ResourceIndicator.validate(Map.get(params, "resource")) do
          {:ok, [single]} -> single in allowed
          _other -> false
        end
    else
      false
    end
  end

  defp default_identity_chaining_type(config) do
    config
    |> Config.identity_chaining()
    |> Keyword.fetch!(:requested_token_types)
    |> hd()
  end

  defp identity_chaining_header_typ(@issued_token_type_id_jag), do: "oauth-id-jag+jwt"
  defp identity_chaining_header_typ(@issued_token_type_jwt), do: "JWT"

  defp mint_identity_chaining_assertion(
         %Request{config: config} = request,
         claims,
         sub,
         target_as,
         resource_claim,
         scope,
         binding,
         requested_type
       ) do
    now = Attesto.NumericDate.now([])
    chaining_opts = Config.identity_chaining(config)
    max_lifetime = Keyword.fetch!(chaining_opts, :assertion_lifetime_seconds)
    header_typ = identity_chaining_header_typ(requested_type)

    with {:ok, authenticated_client_id} <- require_token_client_id(request),
         {:ok, subject_remaining} <- remaining_subject_lifetime(claims, now),
         {:ok, _pairwise_opts} <- pairwise_mint_opts(request),
         lifetime = min(subject_remaining, max_lifetime),
         attrs =
           %{
             sub: sub,
             aud: target_as,
             client_id: authenticated_client_id
           }
           |> maybe_put_attr(:scope, if(scope != [], do: scope))
           |> maybe_put_attr(:resource, resource_claim)
           |> maybe_put_attr(:cnf, chaining_cnf_claim(binding)),
         {:ok, assertion} <-
           IdentityAssertion.sign(attesto_config(config), attrs, now: now, lifetime: lifetime, typ: header_typ) do
      {:ok, identity_chaining_response(assertion, lifetime, scope, requested_type)}
    else
      {:error, reason} -> mint_failure("identity chaining mint failed", reason)
    end
  end

  defp identity_chaining_response(assertion, lifetime, scope, requested_type) do
    base = %{
      access_token: assertion,
      token_type: "N_A",
      issued_token_type: requested_type,
      expires_in: lifetime
    }

    if scope == [], do: base, else: Map.put(base, :scope, Enum.join(scope, " "))
  end

  defp maybe_put_attr(map, _key, nil), do: map
  defp maybe_put_attr(map, key, value), do: Map.put(map, key, value)

  defp chaining_cnf_claim({:dpop, jkt}) when is_binary(jkt) and jkt != "", do: %{"jkt" => jkt}
  defp chaining_cnf_claim(_binding), do: nil

  # An ID-JAG can carry a DPoP key binding (`cnf.jkt`) but not a certificate
  # binding, so chaining a certificate-bound subject token would hand out an
  # unbound assertion for a token that only its certificate holder could use.
  defp require_chainable_binding(%{"cnf" => %{"x5t#S256" => _thumbprint}}) do
    {:error,
     error(@error_invalid_request, "a certificate-bound subject token cannot be chained",
       reason: :certificate_bound_subject_token
     )}
  end

  defp require_chainable_binding(_claims), do: :ok

  defp exchange_actor(claims, authenticated_client_id) do
    actor = %{"sub" => authenticated_client_id}

    prior =
      case Map.get(claims, "act") do
        %{} = nested -> nested
        value when is_binary(value) and value != "" -> %{"sub" => value}
        _ -> prior_client_actor(claims, authenticated_client_id)
      end

    if is_map(prior), do: Map.put(actor, "act", prior), else: actor
  end

  defp prior_client_actor(%{"client_id" => client_id}, authenticated_client_id)
       when is_binary(client_id) and client_id != "" and client_id != authenticated_client_id, do: %{"sub" => client_id}

  defp prior_client_actor(_claims, _authenticated_client_id), do: nil

  defp exchange_extra_claims(claims, principal_kind_claim, config) do
    # `acr` / `auth_time` are reserved: an exchanged (machine-authorized) token
    # must not inherit the subject token's authentication context, which would
    # let token exchange forge a step-up-satisfying token (RFC 9470).
    # `credential_configuration_ids` is also grant-bound: RFC 8693 exchange
    # creates a new grant boundary and must not turn an OID4VCI subject-token
    # entitlement into an exchanger entitlement.
    reserved =
      MapSet.new(
        ~w(iss aud exp iat nbf jti scope sub typ cnf acr auth_time client_id credential_configuration_ids) ++
          [principal_kind_claim] ++ List.wrap(Config.authorization_grant_id_claim(config))
      )

    claims
    |> Enum.reject(fn {key, _value} -> MapSet.member?(reserved, key) end)
    |> Map.new()
  end

  defp build_principal(config, client, subject, scope) do
    case invoke(Config.build_principal_fun(config), [host_client(client), subject, scope]) do
      %{} = principal -> {:ok, principal}
      {:error, :access_denied} -> {:error, :access_denied}
      _ -> {:error, :no_principal_builder}
    end
  end

  defp mint_failure(_label, :unsupported_pairwise_grant) do
    {:error,
     error(@error_unauthorized_client, "pairwise clients are not authorized for this grant type",
       reason: :pairwise_grant_not_allowed
     )}
  end

  defp mint_failure(label, reason) do
    # A mint failure here is a server/config fault, not a client error;
    # surface it as RFC 6749 §5.2 invalid_request rather than leak detail.
    Logger.error("token operation failed", operation: label, reason: LogMetadata.term(reason))
    {:error, error(@error_invalid_request, "unable to issue token", reason: :token_issuance_failed)}
  end

  defp pairwise_mint_opts(%Request{config: config, client: client, grant_type: grant_type}) do
    host = host_client(client)

    if SubjectIdentifier.subject_type(config, host) == "pairwise" and
         grant_type not in SubjectIdentifier.pairwise_allowed_grant_types() do
      {:error, :unsupported_pairwise_grant}
    else
      if grant_type == "client_credentials",
        do: {:ok, []},
        else: SubjectIdentifier.access_token_opts(config, host)
    end
  end

  # RFC 9068 §2.2: `client_id` identifies the authenticated client to which the
  # access token was issued. It is protocol-owned, not an optional host claim.
  # A matching host value remains compatible; a conflict fails closed rather
  # than signing a token whose resource policy and client identity disagree.
  defp put_access_token_client_id(principal, authenticated_client_id) do
    case Map.get(principal, :claims, %{}) do
      claims when is_map(claims) ->
        reconcile_access_token_client_id(
          principal,
          claims,
          Map.get(claims, "client_id"),
          authenticated_client_id
        )

      _invalid_claims ->
        {:error, :invalid_principal_claims}
    end
  end

  defp reconcile_access_token_client_id(principal, claims, nil, auth_id) when is_binary(auth_id) and auth_id != "" do
    {:ok, Map.put(principal, :claims, Map.put(claims, "client_id", auth_id))}
  end

  defp reconcile_access_token_client_id(principal, _claims, existing, auth_id)
       when is_binary(auth_id) and auth_id != "" and existing == auth_id do
    {:ok, principal}
  end

  defp reconcile_access_token_client_id(_principal, _claims, _existing, auth_id)
       when is_binary(auth_id) and auth_id != "" do
    {:error, :conflicting_client_id}
  end

  # Compatibility for trusted direct `Token.issue/2` callers that did not
  # populate `request_client_id` before 2.0.2. The shipped controller always
  # supplies the authenticated snapshot, so only the legacy direct-call
  # boundary may retain a valid builder claim.
  defp reconcile_access_token_client_id(principal, _claims, existing, _authenticated_client_id)
       when is_binary(existing) and existing != "" do
    {:ok, principal}
  end

  defp reconcile_access_token_client_id(_principal, _claims, _existing, _authenticated_client_id) do
    {:error, :missing_client_id}
  end

  # OIDC Core §5.5: the access token carries the claims request object so the
  # UserInfo endpoint can later shape its response. Only the `claims` object is
  # propagated; authentication-context values like nonce/auth_time stay code/ID
  # token state and are not access-token claims.
  #
  # OpenID4VCI 1.0 (2025-09-16) §5: when the authorization request
  # carried `authorization_details` naming `openid_credential` configuration
  # id(s) this issuer offers, `AttestoPhoenix.Controller.AuthorizeController`
  # validated and recorded them onto the code's claims. Carry them onto the
  # access token under the SAME `credential_configuration_ids` claim the
  # `@grant_pre_authorized_code` dispatch clause below binds, so
  # `AttestoPhoenix.Controller.CredentialController`'s entitlement check works
  # unchanged for a wallet that used the ordinary authorization_code flow. A
  # code that carried none (every non-OID4VCI authorization_code grant) adds
  # no such claim.
  defp access_token_claims(grant, credential_ids) do
    claims =
      case Callback.map_value(grant, :claims) do
        map when is_map(map) -> map
        _ -> %{}
      end

    %{}
    |> MapParams.put_optional("claims", requested_userinfo_claims(claims))
    |> MapParams.put_optional("credential_configuration_ids", credential_ids)
  end

  defp requested_userinfo_claims(claims) do
    case id_token_claim(claims, "claims") do
      requested when is_map(requested) -> requested
      _ -> nil
    end
  end

  defp put_refresh_requested_claims(context, grant) do
    case Callback.map_value(grant, :claims) do
      claims when is_map(claims) ->
        case requested_userinfo_claims(claims) do
          requested when is_map(requested) ->
            Map.update(context, :claims, %{"claims" => requested}, &Map.put(&1, "claims", requested))

          _absent ->
            context
        end

      _malformed ->
        context
    end
  end

  defp refresh_requested_claims(context) do
    case get_in(context, [:claims, "claims"]) do
      requested when is_map(requested) -> %{"claims" => requested}
      _absent -> %{}
    end
  end

  # The code's claims carry `credential_configuration_ids` as a string-keyed
  # list (the shape `AttestoPhoenix.Controller.AuthorizeController.code_claims/3`
  # writes); a non-empty list of ids resolves, anything else (absent,
  # malformed, empty) resolves to `nil` so `put_optional/2` adds no claim.
  defp credential_configuration_ids(claims) do
    case Map.get(claims, "credential_configuration_ids") do
      [_ | _] = ids -> ids
      _ -> nil
    end
  end

  # OID4VCI §6.2: the token response echoes the `authorization_details` that
  # were actually granted, each entry naming the `credential_configuration_id`
  # the resulting access token is entitled to and the `credential_identifiers`
  # the wallet then presents at the credential endpoint. This issuer maps each
  # granted configuration to a single credential_identifier equal to its
  # `credential_configuration_id` (a 1:1 mapping the credential endpoint accepts
  # verbatim), which the HAIP profile requires to be present.
  defp maybe_echo_credential_authorization_details(response, grant) do
    case credential_configuration_ids(grant.claims) do
      nil ->
        response

      ids ->
        Map.put(response, :authorization_details, Enum.map(ids, &credential_authorization_detail/1))
    end
  end

  defp credential_authorization_detail(credential_configuration_id) do
    %{
      "type" => "openid_credential",
      "credential_configuration_id" => credential_configuration_id,
      "credential_identifiers" => [credential_configuration_id]
    }
  end

  # Persist only issuer-validated credential IDs and their authorization origin.
  # Scope and RAR permissions are independent (OID4VCI §5.1.2); a removed scope
  # must remove its credential without erasing an explicitly authorized RAR ID.
  # The reserved origin fields stay in grant storage, never in access tokens.
  defp put_refresh_credential_authorization(context, request, grant, scope) do
    case resolve_grant_credential_authorization(request, grant, scope) do
      :none -> context
      {:ok, _effective, claims} -> Map.update(context, :claims, claims, &Map.merge(&1, claims))
    end
  end

  defp code_credential_ids(request, grant, scope) do
    case resolve_grant_credential_authorization(request, grant, scope) do
      {:ok, [_ | _] = effective, _claims} -> effective
      _ -> nil
    end
  end

  defp resolve_grant_credential_authorization(%Request{config: config} = request, grant, scope) do
    supported = Config.credential_configurations_supported(config) || %{}
    grant_claims = Callback.map_value(grant, :claims)
    ids = supported_grant_credential_ids(grant_claims, supported)

    if ids == [] do
      :none
    else
      bindings = grant_credential_scope_bindings(ids, supported, grant.scope)
      explicit = grant_explicit_credential_ids(grant_claims, ids, bindings)

      claims = %{
        "credential_configuration_ids" => ids,
        @credential_details_ids_claim => explicit,
        @credential_scope_bindings_claim => bindings
      }

      # Preserve only rights still authorized by token-endpoint scope policy.
      effective = refresh_credential_ids(request, %{claims: claims, resource: grant.resource}, scope)
      {:ok, effective, Map.put(claims, "credential_configuration_ids", effective)}
    end
  end

  defp supported_grant_credential_ids(grant_claims, supported) when is_map(grant_claims) do
    grant_claims
    |> Map.get("credential_configuration_ids")
    |> valid_credential_ids()
    |> Enum.filter(&Map.has_key?(supported, &1))
  end

  defp supported_grant_credential_ids(_grant_claims, _supported), do: []

  defp grant_credential_scope_bindings(ids, supported, grant_scope) do
    for id <- ids,
        configuration = Map.fetch!(supported, id),
        bound_scope = Map.get(configuration, :scope) || Map.get(configuration, "scope"),
        is_binary(bound_scope) and bound_scope != "" and bound_scope in grant_scope,
        into: %{},
        do: {id, bound_scope}
  end

  # Older codes lacked origin metadata. Keep their scope-backed IDs tied to
  # the original scope; other configured IDs were explicit grant rights.
  defp grant_explicit_credential_ids(grant_claims, ids, bindings) do
    case Map.fetch(grant_claims, @credential_details_ids_claim) do
      {:ok, values} -> values |> valid_credential_ids() |> Enum.filter(&(&1 in ids))
      :error -> ids -- Map.keys(bindings)
    end
  end

  # An explicit `authorization_details` permission does not follow the token's
  # scope, but the client must still be allowed the credential's own scope: a
  # policy change since authorization applies here as it does to scope.
  defp refresh_credential_ids(%Request{config: config, client: client}, context, scope) do
    claims = Map.get(context, :claims, %{})
    supported = Config.credential_configurations_supported(config) || %{}
    ids = valid_credential_ids(Map.get(claims, "credential_configuration_ids"))
    explicit = valid_credential_ids(Map.get(claims, @credential_details_ids_claim))
    bindings = Map.get(claims, @credential_scope_bindings_claim, %{})
    bindings = if is_map(bindings), do: bindings, else: %{}

    Enum.filter(ids, fn id ->
      Map.has_key?(supported, id) and
        ((is_binary(bindings[id]) and bindings[id] in scope) or
           (id in explicit and
              ScopeAuthorization.credential_permitted_for_client?(config, client, id, refresh_resources(context))))
    end)
  end

  defp refresh_credential_claims(request, context, scope, requested) do
    if Map.has_key?(Map.get(context, :claims, %{}), "credential_configuration_ids") do
      ids = refresh_credential_ids(request, context, scope)
      ids = if is_nil(requested), do: ids, else: Enum.filter(ids, &(&1 in requested))
      %{"credential_configuration_ids" => ids}
    else
      %{}
    end
  end

  defp valid_credential_ids(values) when is_list(values) do
    if Enum.all?(values, &(is_binary(&1) and &1 != "")), do: Enum.uniq(values), else: []
  end

  defp valid_credential_ids(_values), do: []

  # RFC 9396 §6.1: a token-request subset narrows this access token; the
  # underlying user authorization is unchanged. Never add request-provided IDs.
  defp requested_credential_configurations(params) do
    case Map.fetch(params, "authorization_details") do
      :error -> {:ok, nil}
      {:ok, value} when is_binary(value) -> parse_requested_credential_configurations(value)
      _ -> invalid_credential_authorization_details()
    end
  end

  defp parse_requested_credential_configurations(value) do
    with {:ok, [_ | _] = entries} <- Attesto.StrictJSON.decode_value(value),
         true <- Enum.all?(entries, &valid_requested_credential_entry?/1) do
      {:ok, entries |> Enum.map(& &1["credential_configuration_id"]) |> Enum.uniq()}
    else
      _ -> invalid_credential_authorization_details()
    end
  end

  defp valid_requested_credential_entry?(%{"type" => "openid_credential", "credential_configuration_id" => id} = entry)
       when is_binary(id) and id != "" do
    Enum.all?(Map.keys(entry), &(&1 in ["type", "credential_configuration_id", "credential_identifiers"])) and
      case Map.fetch(entry, "credential_identifiers") do
        :error -> true
        {:ok, [_ | _] = identifiers} -> Enum.all?(identifiers, &(&1 == id))
        _ -> false
      end
  end

  defp valid_requested_credential_entry?(_entry), do: false

  defp validate_refresh_credential_request(_request, _presented, _scope, nil), do: :ok

  defp validate_refresh_credential_request(%Request{} = request, presented, requested_scope, requested) do
    with {:ok, %{data: context}} <- presented_refresh_record(request, presented),
         scope = if(requested_scope == [], do: context.scope, else: requested_scope),
         permitted = refresh_credential_ids(request, context, scope),
         true <- Enum.all?(requested, &(&1 in permitted)) do
      :ok
    else
      _ -> invalid_credential_authorization_details()
    end
  end

  defp invalid_credential_authorization_details do
    {:error,
     error(:invalid_authorization_details, "credential authorization details exceed the grant or are invalid",
       reason: :authorization_details_invalid
     )}
  end

  # The single eligibility rule for the public grant-ID claim: the ORIGINAL
  # authorization code must have carried a usable family id. Initial emission
  # and refresh provenance both consult this one predicate so the two can never
  # disagree about whether a family is eligible.
  defp eligible_grant_family_id?(family_id), do: is_binary(family_id) and family_id != ""

  defp authorization_grant_id_claims(config, family_id) do
    with true <- eligible_grant_family_id?(family_id),
         claim when is_binary(claim) <- Config.authorization_grant_id_claim(config) do
      %{claim => family_id}
    else
      _ -> %{}
    end
  end

  defp refresh_authorization_grant_id_claims(config, %{
         context: %{
           claims: %{@refresh_grant_type_claim => "authorization_code", @refresh_grant_family_claim => origin_family_id}
         }
       }) do
    authorization_grant_id_claims(config, origin_family_id)
  end

  # Attesto Phoenix 2.14.2 persisted the authorization-code marker but did not
  # yet copy the origin family into the refresh context. That marker is the
  # only safe lineage discriminator: device/CIBA refresh contexts never carry
  # it. For that bounded rolling-upgrade case, the old implementation reused
  # the refresh family's `family_id`, which was the authorization-code family.
  # Never apply this fallback to an unmarked refresh token, and never use it for
  # newly issued tokens (which carry the explicit origin-family marker above).
  defp refresh_authorization_grant_id_claims(config, %{
         family_id: legacy_family_id,
         context: %{claims: %{@refresh_grant_type_claim => "authorization_code"}}
       }) do
    authorization_grant_id_claims(config, legacy_family_id)
  end

  defp refresh_authorization_grant_id_claims(_config, _rotated), do: %{}

  # A token exchanged from an access token derives from that token's
  # authorization grant. The subject token is a verified access token of this
  # server, so its grant-ID claim is library-authored; carry it forward so a
  # host denylist keyed on the claim also reaches the exchanged token.
  defp exchange_authorization_grant_id_claims(config, subject_claims) do
    case Config.authorization_grant_id_claim(config) do
      nil -> %{}
      claim -> authorization_grant_id_claims(config, Map.get(subject_claims, claim))
    end
  end

  # The configured claim is protocol-owned. Unsupported grants pass no trusted
  # value and therefore remove any host-fabricated value; authorization-code and
  # refresh paths merge their authoritative family id after that removal.
  defp merge_principal_claims(config, principal, extra_claims) when map_size(extra_claims) == 0 do
    case {Config.authorization_grant_id_claim(config), Map.fetch(principal, :claims)} do
      {claim, {:ok, claims}} when is_binary(claim) and is_map(claims) ->
        Map.put(principal, :claims, Map.delete(claims, claim))

      _ ->
        principal
    end
  end

  defp merge_principal_claims(config, principal, extra_claims) do
    claims =
      case Map.get(principal, :claims) do
        claims when is_map(claims) ->
          claims
          |> drop_authorization_grant_id_claim(config)
          |> Map.merge(extra_claims)

        _ ->
          extra_claims
      end

    Map.put(principal, :claims, claims)
  end

  defp drop_authorization_grant_id_claim(claims, config) do
    case Config.authorization_grant_id_claim(config) do
      nil -> claims
      claim -> Map.delete(claims, claim)
    end
  end

  # ── Sender-constraint resolution (RFC 9449 / RFC 8705) ───────────────────

  # Delegate to the conn-free `SenderConstraint` core, passing the input the
  # controller lifted off the conn. A required-but-absent DPoP nonce surfaces
  # as a `use_dpop_nonce` error whose `:headers` carry the fresh `DPoP-Nonce`,
  # rendered verbatim by the controller.
  defp resolve_sender_constraint(%Request{} = request) do
    SenderConstraint.resolve(request.config, request.sender_constraint_input, request.client)
  end

  # ── Configuration / protocol-config derivation ───────────────────────────

  # The `Attesto.Config` consumed by `Attesto.Token`. Derived from the same
  # `%AttestoPhoenix.Config{}`; Config resolves the host's principal-kind
  # policy as part of deriving the protocol config.
  defp attesto_config(config), do: Config.to_attesto_config(config)

  # ── Configured-callback access ───────────────────────────────────────────

  # Legacy direct `Token.issue/2` callers may not have populated the request
  # snapshot. Resolve their opaque client once for compatibility. Controller
  # requests always arrive with the exact credential-carried identifier, so no
  # callback is invoked after authentication and no later callback change can
  # relabel state, tokens, ID Tokens, or audit events.
  defp snapshot_client_id(%Request{request_client_id: client_id} = request)
       when is_binary(client_id) and client_id != "", do: request

  defp snapshot_client_id(%Request{config: config, client: client} = request) do
    %{request | request_client_id: Config.client_identifier(config, client)}
  end

  defp token_client_id(%Request{} = request) do
    case request.request_client_id do
      client_id when is_binary(client_id) and client_id != "" -> client_id
      _missing -> nil
    end
  end

  defp require_token_client_id(%Request{} = request) do
    case token_client_id(request) do
      client_id when is_binary(client_id) and client_id != "" -> {:ok, client_id}
      _missing -> {:error, :missing_client_id}
    end
  end

  # Host *policy* callbacks (`:authorize_scope`, `:build_principal`,
  # `:build_refresh_principal`, `:build_id_token_claims`,
  # `:issue_refresh_token?`, `:client_grant_types`) are
  # written for the host's own client shape. A CIMD client is handed to them as
  # its bare, string-keyed metadata map (shaped like a `:load_client` result,
  # `draft-ietf-oauth-client-id-metadata-document-03`), with the internal
  # `%CIMDClient{metadata: _}` tag stripped, so a CIMD-aware host reads it like any client map.
  # A registered client passes through untouched.
  #
  # One guard: a CIMD document need NOT declare a `scope` member, so the bare map
  # carries no scope key at all - and `:authorize_scope` fires on every token
  # exchange, including the authorization_code grant a CIMD client actually uses.
  # A scope policy written for a registered client reads `client.scopes`, which
  # would `KeyError` on the bare map. Expose the document's *declared* scopes (or
  # an empty set) under the atom `:scopes` key so that callback degrades to an
  # empty set instead of raising; the host still owns what an empty set grants.
  defp host_client(client), do: ClientIdMetadata.host_client(client)

  # The `Attesto.CodeStore` / `Attesto.RefreshStore` backing each stateful
  # grant. Resolved from the configuration so the host owns persistence; this
  # module hardcodes no store module.
  defp grant_store(config, key), do: Callback.config_callback(config, key)

  # ── Audit events (returned as data; the controller emits) ────────────────

  # `subject` is the resource owner the token was issued for: the redeemed
  # grant's subject, or the subject token's `sub` on token exchange. It is `nil`
  # for `client_credentials`, which has no resource owner.
  defp token_issued_event(request, subject, scope, grant_type, token_type, binding) do
    issued_like_event(request, :token_issued, event_subject(subject), scope, grant_type, token_type, binding)
  end

  defp event_subject(subject) when is_binary(subject) and subject != "", do: subject
  defp event_subject(_subject), do: nil

  defp refresh_rotated_event(request, subject, scope, grant_type, token_type, binding) do
    issued_like_event(request, :refresh_rotated, subject, scope, grant_type, token_type, binding)
  end

  defp refresh_issued_event(request, subject, scope, grant_type, token_type, binding) do
    issued_like_event(request, :refresh_issued, subject, scope, grant_type, token_type, binding)
  end

  defp issued_like_event(request, name, subject, scope, grant_type, token_type, binding) do
    Event.new(name, %{
      subject: subject,
      client_id: token_client_id(request),
      scope: Enum.join(List.wrap(scope), " "),
      grant_type: grant_type,
      metadata:
        %{client_ip: request.client_ip}
        |> Map.merge(sender_constraint_metadata(token_type, binding))
    })
  end

  defp refresh_reuse_detected_event(request) do
    Event.new(:refresh_reuse_detected, %{
      client_id: token_client_id(request),
      grant_type: "refresh_token",
      result: :reuse_detected,
      metadata: %{client_ip: request.client_ip, reason: :reuse_detected}
    })
  end

  defp sender_constraint_metadata(token_type, :none) do
    %{
      token_type: token_type,
      sender_constraint: :none,
      cnf: nil
    }
  end

  defp sender_constraint_metadata(token_type, {:dpop, jkt}) do
    %{
      token_type: token_type,
      sender_constraint: :dpop,
      cnf: %{"jkt" => jkt}
    }
  end

  defp sender_constraint_metadata(token_type, {:mtls, x5t}) do
    %{
      token_type: token_type,
      sender_constraint: :mtls,
      cnf: %{"x5t#S256" => x5t}
    }
  end

  # RFC 6749 §5.2: the audit event for a denied grant. The error code is the
  # atom `err.error`; it rides as its wire string. The `:scope` and
  # `:grant_type` are the requested values off the request (not a resolved
  # grant), and the `client_id` is the immutable authenticated identifier
  # snapshot used throughout the grant.
  defp denied_event(request, %OAuthError{} = err) do
    code = Atom.to_string(err.error)
    client_id = denial_client_id(request)

    Event.new(:token_denied, %{
      client_id: client_id,
      scope: optional_param(request.params, "scope"),
      grant_type: request.grant_type,
      result: code,
      metadata:
        %{
          client_ip: request.client_ip,
          client_id: client_id,
          reason: err.error,
          error: code,
          error_description: err.error_description,
          http_status: err.status
        }
        |> Map.merge(SenderConstraint.audit_metadata(request.config, request.sender_constraint_input))
        |> Enum.reject(fn {key, value} -> key != :cnf and is_nil(value) end)
        |> Map.new()
    })
  end

  defp denial_client_id(request), do: token_client_id(request)

  # ── Request helpers ──────────────────────────────────────────────────────

  defp require_param(params, key) do
    case params[key] do
      value when is_binary(value) and value != "" -> {:ok, value}
      _ -> {:error, error(@error_invalid_request, "missing #{key}", reason: :missing_parameter)}
    end
  end

  defp optional_param(params, key) do
    case params[key] do
      value when is_binary(value) and value != "" -> value
      _ -> nil
    end
  end

  # The marker is derived only from the library-controlled dispatch grant type;
  # host principal/grant claims are never copied into this internal claims map.
  # If the feature is disabled when the family starts, omit the marker so later
  # configuration cannot introduce a family claim that the initial token lacked.
  #
  # `family_id` is the ORIGINAL code's family, not the refresh family. The
  # refresh family is generated by Attesto.RefreshToken.issue/3 and is internal
  # rotation state. Gating the provenance marker on the origin family prevents
  # the generated identifier from becoming a public claim by accident.
  defp put_refresh_grant_provenance(context, config, grant_type, family_id) do
    if Config.authorization_grant_id_claim(config) && eligible_grant_family_id?(family_id) do
      provenance = %{
        @refresh_grant_type_claim => grant_type,
        @refresh_grant_family_claim => family_id
      }

      Map.update(context, :claims, provenance, &Map.merge(&1, provenance))
    else
      context
    end
  end

  # Preserve the host-authenticated browser/session identifier inside the
  # refresh grant so a later refresh can check that exact session instead of a
  # current browser session or a subject-wide approximation. The reserved key
  # stays internal and is never copied into an access token.
  defp put_refresh_session_id(context, grant) do
    claims = Callback.map_value(grant, :claims)

    case if(is_map(claims), do: Map.get(claims, "sid")) do
      session_id when is_binary(session_id) and session_id != "" ->
        Map.update(
          context,
          :claims,
          %{@refresh_session_id_claim => session_id},
          &Map.put(&1, @refresh_session_id_claim, session_id)
        )

      _absent_or_invalid ->
        context
    end
  end

  defp put_optional_kw(kw, _key, nil), do: kw
  defp put_optional_kw(kw, _key, []), do: kw
  defp put_optional_kw(kw, key, value), do: Keyword.put(kw, key, value)

  # Callback invocation delegates to `AttestoPhoenix.Callback`, except that an
  # absent (`nil`) callback becomes the `:no_callback` sentinel its callers
  # branch on (rather than raising a FunctionClauseError).
  defp invoke(nil, _args), do: :no_callback
  defp invoke(callback, args), do: Callback.invoke(callback, args)

  # ── Errors (RFC 6749 §5.2) ───────────────────────────────────────────────

  # `code` is a compile-time RFC 6749 §5.2 error-code atom (the `@error_*`
  # attributes); it is passed straight to `OAuthError.new/3`, which requires an
  # atom. No string-to-atom resolution, so this can never raise on an unknown
  # code the way `String.to_existing_atom/1` would.
  defp error(code, description, opts) do
    OAuthError.new(code, description, status: 400, reason: Keyword.get(opts, :reason))
  end

  # RFC 6749 §5.2: redemption failures map to invalid_grant with one generic
  # description; the specific internal reason is not exposed to the client.
  # Authorization-code reuse detection is also invalid_grant on the wire (the
  # family is already revoked in the store), so a captured-code replay learns
  # nothing. Refresh-token rotation failures use `refresh_grant_error/1` below.
  defp grant_error(:invalid_scope, reason),
    do: error(@error_invalid_scope, "requested scope exceeds the grant", reason: reason)

  # RFC 8707 §2: a refresh `resource` that is not a subset of the resources the
  # original grant was bound to cannot be honored (narrowing only, never widen).
  defp grant_error(:invalid_target, reason),
    do: error(@error_invalid_target, "the requested resource is not within the grant", reason: reason)

  defp grant_error(_reason, telemetry_reason),
    do: error(@error_invalid_grant, "authorization grant is invalid or expired", reason: telemetry_reason)

  defp authorization_code_error(:expired), do: grant_error(:expired, :authorization_code_expired)
  defp authorization_code_error(:invalid_grant), do: grant_error(:invalid_grant, :authorization_code_unknown)
  defp authorization_code_error(:reuse_detected), do: grant_error(:reuse_detected, :authorization_code_reuse_detected)

  defp authorization_code_error(reason) when reason in [:client_required, :client_mismatch],
    do: grant_error(reason, :authorization_code_client_mismatch)

  defp authorization_code_error(:redirect_uri_mismatch),
    do: grant_error(:redirect_uri_mismatch, :authorization_code_redirect_uri_mismatch)

  defp authorization_code_error(:pkce_failed), do: grant_error(:pkce_failed, :authorization_code_pkce_failed)

  defp authorization_code_error(:dpop_proof_required),
    do: grant_error(:dpop_proof_required, :authorization_code_dpop_required)

  defp authorization_code_error(:dpop_binding_mismatch),
    do: grant_error(:dpop_binding_mismatch, :authorization_code_dpop_mismatch)

  defp authorization_code_error(reason), do: grant_error(reason, :authorization_code_invalid)

  # RFC 6749 §5.2 keeps every refresh-token failure on `invalid_grant`; the
  # description tells the client holding the token what happened to it, so the
  # client can tell an expired or revoked authorization (send the user back
  # through authorization) from a missing or mismatched proof (fix the request).
  # A party replaying a stolen, already-rotated token learns only that the
  # authorization is now revoked. A token whose family was revoked earlier is
  # no longer found, so it gets the same text as an unknown token; client and
  # issuer binding failures share that text too, because a different answer
  # would tell a presenter the token was issued to someone else. No description
  # carries a token value, identifier, timestamp, or store detail.
  defp refresh_grant_error(:expired),
    do: error(@error_invalid_grant, "the refresh token has expired", reason: :refresh_token_expired)

  defp refresh_grant_error(:reuse_detected),
    do:
      error(
        @error_invalid_grant,
        "the refresh token was already used; every token from this authorization has been revoked",
        reason: :refresh_token_reuse_detected
      )

  defp refresh_grant_error(:grant_revoked),
    do:
      error(@error_invalid_grant, "the authorization behind the refresh token has been revoked",
        reason: :refresh_token_revoked
      )

  defp refresh_grant_error(:dpop_proof_required),
    do:
      error(@error_invalid_grant, "a DPoP proof is required for this refresh token",
        reason: :refresh_token_dpop_required
      )

  defp refresh_grant_error(:dpop_proof_unexpected),
    do:
      error(@error_invalid_grant, "this refresh token is not bound to a DPoP key",
        reason: :refresh_token_dpop_unexpected
      )

  defp refresh_grant_error(:dpop_binding_mismatch),
    do:
      error(@error_invalid_grant, "the DPoP proof key does not match the key this refresh token is bound to",
        reason: :refresh_token_dpop_mismatch
      )

  defp refresh_grant_error(:attestation_proof_required),
    do:
      error(@error_invalid_grant, "a client attestation proof is required for this refresh token",
        reason: :refresh_token_attestation_required
      )

  defp refresh_grant_error(:attestation_proof_unexpected),
    do:
      error(@error_invalid_grant, "this refresh token is not bound to a client instance key",
        reason: :refresh_token_attestation_unexpected
      )

  defp refresh_grant_error(:attestation_binding_mismatch),
    do:
      error(@error_invalid_grant, "the client attestation key does not match the key this refresh token is bound to",
        reason: :refresh_token_attestation_mismatch
      )

  defp refresh_grant_error(:mtls_certificate_required),
    do:
      error(@error_invalid_grant, "a client certificate is required for this refresh token",
        reason: :refresh_token_certificate_required
      )

  defp refresh_grant_error(:mtls_certificate_mismatch),
    do:
      error(@error_invalid_grant, "the client certificate does not match the one this refresh token is bound to",
        reason: :refresh_token_certificate_mismatch
      )

  defp refresh_grant_error(:invalid_scope), do: grant_error(:invalid_scope, :refresh_token_scope_exceeded)
  defp refresh_grant_error(:invalid_target), do: grant_error(:invalid_target, :refresh_token_resource_not_allowed)

  defp refresh_grant_error(reason) when reason in [:client_required, :client_mismatch],
    do:
      error(@error_invalid_grant, "the refresh token is invalid or its authorization was revoked",
        reason: :refresh_token_client_mismatch
      )

  defp refresh_grant_error(:issuer_mismatch),
    do:
      error(@error_invalid_grant, "the refresh token is invalid or its authorization was revoked",
        reason: :refresh_token_issuer_mismatch
      )

  defp refresh_grant_error(_reason),
    do:
      error(@error_invalid_grant, "the refresh token is invalid or its authorization was revoked",
        reason: :refresh_token_unknown
      )

  defp temporarily_unavailable_error do
    OAuthError.new(:temporarily_unavailable, "temporarily unavailable",
      status: 503,
      reason: :refresh_token_temporarily_unavailable
    )
  end
end
