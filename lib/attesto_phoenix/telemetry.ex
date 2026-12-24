defmodule AttestoPhoenix.Telemetry do
  @moduledoc """
  Privacy-safe `:telemetry` spans for authorization-server endpoint outcomes.

  These events make routine endpoint outcomes and failures diagnosable without
  logging request bodies, tokens, secrets, authorization codes, arbitrary
  claims, raw exception messages, or stack traces.

  ## Endpoint span events

  Each instrumented endpoint emits a standard `:start`, `:stop`, and
  `:exception` event sequence. `:start` carries `%{system_time, monotonic_time}`;
  `:stop` and `:exception` carry `%{duration, monotonic_time}` in native
  monotonic time units.

  ### Token endpoint (`POST /oauth/token`)

    * `[:attesto_phoenix, :token, :start]` - metadata: `%{grant_type}`
    * `[:attesto_phoenix, :token, :stop]` - metadata:
      `%{outcome, grant_type, error, reason, client_id, status}`
    * `[:attesto_phoenix, :token, :exception]` - metadata:
      `%{outcome, kind, grant_type, error, reason, client_id, status}`

  ### Registration endpoint (`/oauth/register` and `/oauth/register/:client_id`)

    * `[:attesto_phoenix, :registration, :start]` - metadata: `%{action}`
    * `[:attesto_phoenix, :registration, :stop]` - metadata:
      `%{action, outcome, error, reason, client_id, status}`
    * `[:attesto_phoenix, :registration, :exception]` - metadata:
      `%{action, outcome, kind, error, reason, client_id, status}`

  ### Authorization endpoint (`GET` / `POST /oauth/authorize`)

    * `[:attesto_phoenix, :authorization, :start]` - metadata: `%{}`
    * `[:attesto_phoenix, :authorization, :stop]` - metadata:
      `%{outcome, disposition, error, reason, client_id, status}`
    * `[:attesto_phoenix, :authorization, :exception]` - metadata:
      `%{outcome, kind, error, reason, client_id, status}`

  ## Bounded fields and privacy boundary

    * `outcome` is `:ok`, `:error`, `:exception`, or (for authorization UI
      handoffs) `:interaction`.
    * `grant_type` is drawn from the closed set of OAuth/OIDC grant types
      supported by this package, `"unknown"` for an unrecognized non-empty
      value, or `nil` when omitted.
    * `action` is `:create`, `:show`, `:update`, or `:delete`.
    * `disposition` is `:redirect`, `:form_post`, `:direct`, or `:interaction`.
    * `error` is a bounded RFC error-code string (such as `"invalid_grant"`,
      `"invalid_client"`, `"invalid_target"`, `"invalid_client_metadata"`,
      `"invalid_redirect_uri"`, `"unauthorized_client"`, `"invalid_scope"`),
      or `nil` on success / interaction handoff / HTTP 405.
    * `reason` is a closed-set diagnostic atom (for example
      `:refresh_token_expired`, `:refresh_token_revoked`,
      `:refresh_token_unknown`, `:client_unknown`, `:resource_not_allowed`,
      `:invalid_redirect_uri`, `:invalid_client_metadata`, `:invalid_scope`,
      `:unauthorized_client`), or `nil` on normal success.
    * `status` is the HTTP response status code (`100..599`).
    * `kind` on `:exception` events is `:error`, `:exit`, or `:throw`. Raw
      exception structs, exception messages, exit/throw terms, and stack traces
      are **never** included in telemetry metadata.
    * `client_id` is included when present and valid (non-blank UTF-8, no
      control characters, Unicode line separators, or bidirectional formatting
      controls, at most 256 bytes); ambiguous/duplicate or oversized values are
      omitted (`nil`). It is safe as structured telemetry metadata but is not
      escaped for any textual log format.

  Malformed client input refused before an endpoint span starts emits a
  synthetic `:start` followed by `:stop` with `outcome: :error`. A missing
  duplicate-parameter body reader is a host configuration failure and instead
  emits `:exception` with `outcome: :exception`.

  **Never use `client_id` as a metric label.** Its cardinality is unbounded and
  partially client-controlled on unauthenticated failure paths. Use bounded
  fields (`outcome`, `grant_type`, `action`, `disposition`, `error`, `reason`,
  `status`) for metrics, and keep `client_id` in structured logs or traces.

  Tokens, client secrets, authorization codes, PKCE values, DPoP proofs, client
  assertions, request bodies, arbitrary claims, redirect URIs, `state`,
  `nonce`, raw exception messages, and stack traces never appear in any
  metadata emitted by this module.

  ## Attaching

      :telemetry.attach_many(
        "attesto-phoenix-endpoints",
        AttestoPhoenix.Telemetry.events(),
        &MyApp.OAuthTelemetry.handle_event/4,
        nil
      )
  """

  alias AttestoPhoenix.Controller.{AuthorizeController, RegistrationController, TokenController}

  @type endpoint :: :token | :registration | :authorization
  @type registration_action :: :create | :show | :update | :delete
  @type authorization_disposition :: :redirect | :form_post | :direct | :interaction

  @known_grant_types [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "urn:openid:params:grant-type:ciba"
  ]

  @registration_actions [:create, :show, :update, :delete]
  @authorization_dispositions [:redirect, :form_post, :direct, :interaction]

  @token_errors [
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
    "invalid_target",
    "invalid_dpop_proof",
    "use_dpop_nonce",
    "invalid_authorization_details",
    "authorization_pending",
    "slow_down",
    "expired_token",
    "access_denied",
    "use_attestation_challenge",
    "use_fresh_attestation",
    "temporarily_unavailable",
    "server_error"
  ]

  @registration_errors [
    "invalid_request",
    "invalid_client_metadata",
    "invalid_redirect_uri",
    "invalid_software_statement",
    "unapproved_software_statement",
    "invalid_token",
    "invalid_scope",
    "unauthorized_client",
    "access_denied",
    "temporarily_unavailable",
    "server_error"
  ]

  @authorization_errors [
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "invalid_target",
    "invalid_authorization_details",
    "invalid_request_object",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
    "invalid_request_uri",
    "login_required",
    "consent_required",
    "interaction_required",
    "account_selection_required",
    "server_error",
    "temporarily_unavailable"
  ]

  @all_error_strings Enum.uniq(@token_errors ++ @registration_errors ++ @authorization_errors)
  @error_atom_to_string Map.new(@all_error_strings, &{String.to_atom(&1), &1})
  @error_string_to_atom Map.new(@all_error_strings, &{&1, String.to_atom(&1)})

  @exception_reasons [
    :bad_request,
    :argument_error,
    :key_error,
    :runtime_error,
    :function_clause_error,
    :match_error,
    :undefined_function_error,
    :duplicate_parameter,
    :missing_body_analysis,
    :query_on_post,
    :exception,
    :exit,
    :throw
  ]

  @token_reasons Enum.uniq(
                   @exception_reasons ++
                     Enum.map(@token_errors, &String.to_atom/1) ++
                     [
                       :missing_content_type,
                       :unsupported_content_type,
                       :query_parameters_not_allowed,
                       :multiple_dpop_proofs,
                       :insecure_transport,
                       :missing_grant_type,
                       :client_unknown,
                       :client_revoked,
                       :client_secret_invalid,
                       :client_auth_required,
                       :client_auth_method_unsupported,
                       :client_auth_method_mismatch,
                       :multiple_client_auth_methods,
                       :malformed_basic_auth,
                       :client_id_mismatch,
                       :client_not_public,
                       :client_assertion_invalid,
                       :client_assertion_replay,
                       :client_attestation_invalid,
                       :client_attestation_challenge_required,
                       :client_attestation_expired,
                       :client_mtls_invalid,
                       :client_metadata_unavailable,
                       :client_grant_type_not_allowed,
                       :client_grant_types_not_configured,
                       :confidential_client_required,
                       :pairwise_grant_not_allowed,
                       :missing_parameter,
                       :refresh_token_expired,
                       :refresh_token_revoked,
                       :refresh_token_reuse_detected,
                       :refresh_token_unknown,
                       :refresh_token_client_mismatch,
                       :refresh_token_issuer_mismatch,
                       :refresh_token_dpop_required,
                       :refresh_token_dpop_unexpected,
                       :refresh_token_dpop_mismatch,
                       :refresh_token_attestation_required,
                       :refresh_token_attestation_unexpected,
                       :refresh_token_attestation_mismatch,
                       :refresh_token_certificate_required,
                       :refresh_token_certificate_mismatch,
                       :refresh_token_scope_exceeded,
                       :refresh_token_resource_not_allowed,
                       :refresh_token_principal_denied,
                       :refresh_token_temporarily_unavailable,
                       :authorization_code_unknown,
                       :authorization_code_expired,
                       :authorization_code_reuse_detected,
                       :authorization_code_client_mismatch,
                       :authorization_code_redirect_uri_mismatch,
                       :authorization_code_pkce_failed,
                       :authorization_code_dpop_required,
                       :authorization_code_dpop_mismatch,
                       :authorization_code_invalid,
                       :resource_invalid,
                       :resource_not_allowed,
                       :resource_exceeds_grant,
                       :scope_not_allowed,
                       :scope_exceeds_grant,
                       :scope_exceeds_request,
                       :dpop_proof_required,
                       :dpop_proof_invalid,
                       :dpop_proof_replay,
                       :dpop_nonce_required,
                       :mtls_certificate_required,
                       :mtls_certificate_invalid,
                       :device_code_pending,
                       :device_code_slow_down,
                       :device_code_expired,
                       :device_code_denied,
                       :device_code_invalid,
                       :ciba_pending,
                       :ciba_slow_down,
                       :ciba_expired,
                       :ciba_denied,
                       :ciba_unauthorized_client,
                       :ciba_invalid,
                       :pre_authorized_code_expired,
                       :pre_authorized_code_tx_code_invalid,
                       :pre_authorized_code_invalid,
                       :subject_token_invalid,
                       :subject_token_revoked,
                       :subject_token_type_unsupported,
                       :requested_token_type_unsupported,
                       :identity_assertion_invalid,
                       :identity_assertion_replay,
                       :identity_assertion_binding_invalid,
                       :subject_denied,
                       :authorization_details_invalid,
                       :token_issuance_failed,
                       :unknown_error
                     ]
                 )

  @registration_reasons Enum.uniq(
                          @exception_reasons ++
                            Enum.map(@registration_errors, &String.to_atom/1) ++
                            [
                              :insecure_transport,
                              :registration_disabled,
                              :registration_management_not_configured,
                              :unsupported_content_type,
                              :invalid_grant_types,
                              :invalid_response_types,
                              :invalid_auth_method,
                              :invalid_jwks,
                              :client_id_mismatch,
                              :immutable_metadata_change,
                              :invalid_registration_token,
                              :method_not_allowed,
                              :registration_rejected,
                              :registration_temporarily_unavailable,
                              :unknown_error
                            ]
                        )

  @authorization_reasons Enum.uniq(
                           @exception_reasons ++
                             Enum.map(@authorization_errors, &String.to_atom/1) ++
                             [
                               :authentication_interaction,
                               :consent_interaction,
                               :insecure_transport,
                               :embedded_user_agent,
                               :invalid_client_id,
                               :client_unknown,
                               :client_revoked,
                               :client_metadata_unavailable,
                               :missing_redirect_uri,
                               :invalid_redirect_uri,
                               :redirect_uri_not_registered,
                               :request_uri_client_mismatch,
                               :invalid_resume,
                               :resume_with_parameters,
                               :par_required,
                               :par_request_uri_consumed,
                               :invalid_nonce,
                               :resource_not_allowed,
                               :max_age_exceeded,
                               :max_age_violation,
                               :prompt_login_violation,
                               :authenticate_callback_missing,
                               :authenticate_callback_invalid,
                               :consent_callback_invalid,
                               :missing_public_client_consent,
                               :missing_credential_consent,
                               :private_context_invalid,
                               :code_issuance_failed,
                               :unknown_error
                             ]
                         )

  @events [
    [:attesto_phoenix, :token, :start],
    [:attesto_phoenix, :token, :stop],
    [:attesto_phoenix, :token, :exception],
    [:attesto_phoenix, :registration, :start],
    [:attesto_phoenix, :registration, :stop],
    [:attesto_phoenix, :registration, :exception],
    [:attesto_phoenix, :authorization, :start],
    [:attesto_phoenix, :authorization, :stop],
    [:attesto_phoenix, :authorization, :exception]
  ]

  @doc "Every endpoint outcome event this module emits, for `:telemetry.attach_many/4`."
  @spec events() :: [[atom()]]
  def events, do: @events

  @doc "The closed set of OAuth/OIDC `grant_type` strings preserved verbatim in token telemetry."
  @spec known_grant_types() :: [String.t()]
  def known_grant_types, do: @known_grant_types

  @doc false
  @spec span(endpoint(), map(), (-> {result, map()})) :: result when result: var
  def span(endpoint, start_meta, fun)
      when endpoint in [:token, :registration, :authorization] and is_map(start_meta) and is_function(fun, 0) do
    start_time = System.monotonic_time()
    normalized_start = normalize_start_metadata(endpoint, start_meta)

    :telemetry.execute(
      [:attesto_phoenix, endpoint, :start],
      %{system_time: System.system_time(), monotonic_time: start_time},
      normalized_start
    )

    context_key = context_key(endpoint)
    previous_context = Process.get(context_key)
    Process.put(context_key, initial_context(endpoint, start_meta))

    try do
      {result, stop_meta} = fun.()
      stop_time = System.monotonic_time()
      active_context = Process.get(context_key, %{})

      :telemetry.execute(
        [:attesto_phoenix, endpoint, :stop],
        %{duration: stop_time - start_time, monotonic_time: stop_time},
        normalize_stop_metadata(endpoint, active_context, stop_meta)
      )

      result
    catch
      kind, reason ->
        stacktrace = __STACKTRACE__
        stop_time = System.monotonic_time()
        active_context = Process.get(context_key, %{})

        :telemetry.execute(
          [:attesto_phoenix, endpoint, :exception],
          %{duration: stop_time - start_time, monotonic_time: stop_time},
          normalize_exception_metadata(endpoint, active_context, kind, reason)
        )

        :erlang.raise(kind, reason, stacktrace)
    after
      restore_context(context_key, previous_context)
    end
  end

  @doc false
  @spec put_context(endpoint(), map()) :: :ok
  def put_context(endpoint, updates) when endpoint in [:token, :registration, :authorization] and is_map(updates) do
    context_key = context_key(endpoint)

    case Process.get(context_key) do
      current when is_map(current) ->
        Process.put(context_key, merge_context(endpoint, current, updates))

      _inactive ->
        :ok
    end

    :ok
  end

  @doc false
  @spec emit_request_validation_refusal(Plug.Conn.t(), module(), term(), String.t()) :: :ok
  def emit_request_validation_refusal(%Plug.Conn{} = conn, controller, raw_reason, error \\ "invalid_request") do
    case endpoint_for_controller(controller) do
      nil ->
        :ok

      endpoint ->
        now = System.monotonic_time()
        {reason, repeated} = normalize_validation_reason(raw_reason, conn)
        start_meta = validation_start_meta(endpoint, conn, repeated)
        context = validation_context(endpoint, conn, repeated, start_meta)

        :telemetry.execute(
          [:attesto_phoenix, endpoint, :start],
          %{system_time: System.system_time(), monotonic_time: now},
          normalize_start_metadata(endpoint, start_meta)
        )

        emit_validation_terminal(endpoint, context, reason, error, now)
    end
  end

  @doc false
  @spec normalize_grant_type(term()) :: String.t() | nil
  def normalize_grant_type(gt) when gt in @known_grant_types, do: gt
  def normalize_grant_type(gt) when is_binary(gt) and byte_size(gt) > 0, do: "unknown"
  def normalize_grant_type(_other), do: nil

  @doc false
  @spec sanitize_client_id(term()) :: String.t() | nil
  def sanitize_client_id(value) do
    case Attesto.Telemetry.sanitize_client_id(value) do
      {:ok, client_id} -> client_id
      :error -> nil
    end
  end

  @doc false
  @spec normalize_status(term(), pos_integer()) :: pos_integer()
  def normalize_status(status, _fallback) when is_integer(status) and status >= 100 and status <= 599, do: status
  def normalize_status(_other, fallback), do: fallback

  @doc false
  @spec basic_client_id(Plug.Conn.t()) :: String.t() | nil
  def basic_client_id(%Plug.Conn{} = conn) do
    with ["Basic " <> encoded] <- Plug.Conn.get_req_header(conn, "authorization"),
         true <- byte_size(encoded) <= 4_096,
         {:ok, decoded} <- Base.decode64(encoded),
         [client_id, _secret] <- String.split(decoded, ":", parts: 2) do
      client_id |> URI.decode_www_form() |> sanitize_client_id()
    else
      _other -> nil
    end
  rescue
    _error -> nil
  end

  # ── Private normalization helpers ────────────────────────────────────────

  defp context_key(endpoint), do: {__MODULE__, :context, endpoint}

  defp restore_context(key, nil), do: Process.delete(key)
  defp restore_context(key, previous), do: Process.put(key, previous)

  defp initial_context(:token, meta) do
    %{
      grant_type: normalize_grant_type(Map.get(meta, :grant_type)),
      client_id: sanitize_client_id(Map.get(meta, :client_id))
    }
  end

  defp initial_context(:registration, meta) do
    %{
      action: normalize_action(Map.get(meta, :action)),
      client_id: sanitize_client_id(Map.get(meta, :client_id))
    }
  end

  defp initial_context(:authorization, meta) do
    %{client_id: sanitize_client_id(Map.get(meta, :client_id))}
  end

  defp merge_context(:token, current, updates) do
    current
    |> maybe_update_field(updates, :grant_type, &normalize_grant_type/1)
    |> maybe_update_field(updates, :client_id, &sanitize_client_id/1)
  end

  defp merge_context(:registration, current, updates) do
    current
    |> maybe_update_field(updates, :action, &normalize_action/1)
    |> maybe_update_field(updates, :client_id, &sanitize_client_id/1)
  end

  defp merge_context(:authorization, current, updates) do
    maybe_update_field(current, updates, :client_id, &sanitize_client_id/1)
  end

  defp maybe_update_field(current, updates, key, normalize) do
    case Map.fetch(updates, key) do
      {:ok, value} -> Map.put(current, key, normalize.(value))
      :error -> current
    end
  end

  defp normalize_start_metadata(:token, meta) do
    %{grant_type: normalize_grant_type(Map.get(meta, :grant_type))}
  end

  defp normalize_start_metadata(:registration, meta) do
    %{action: normalize_action(Map.get(meta, :action))}
  end

  defp normalize_start_metadata(:authorization, _meta), do: %{}

  defp emit_validation_terminal(endpoint, context, :missing_body_analysis, _error, now) do
    :telemetry.execute(
      [:attesto_phoenix, endpoint, :exception],
      %{duration: 0, monotonic_time: now},
      build_exception_metadata(
        endpoint,
        context,
        :error,
        "invalid_request",
        :missing_body_analysis,
        400
      )
    )
  end

  defp emit_validation_terminal(endpoint, context, reason, error, now) do
    metadata =
      normalize_stop_metadata(endpoint, context, %{
        outcome: :error,
        error: error,
        reason: reason,
        status: 400
      })

    :telemetry.execute(
      [:attesto_phoenix, endpoint, :stop],
      %{duration: 0, monotonic_time: now},
      metadata
    )
  end

  defp normalize_stop_metadata(:token, context, stop_meta) do
    outcome = normalize_outcome(:token, Map.get(stop_meta, :outcome))
    status = normalize_status(Map.get(stop_meta, :status), if(outcome == :ok, do: 200, else: 400))
    error = if outcome == :error, do: normalize_error(:token, Map.get(stop_meta, :error), status)
    reason = if outcome == :error, do: normalize_reason(:token, Map.get(stop_meta, :reason), error)

    %{
      client_id: resolve_client_id(stop_meta, context),
      error: error,
      grant_type: resolve_grant_type(stop_meta, context),
      outcome: outcome,
      reason: reason,
      status: status
    }
  end

  defp normalize_stop_metadata(:registration, context, stop_meta) do
    outcome = normalize_outcome(:registration, Map.get(stop_meta, :outcome))
    status = normalize_status(Map.get(stop_meta, :status), if(outcome == :ok, do: 200, else: 400))

    error =
      if outcome == :error and not is_nil(Map.get(stop_meta, :error)),
        do: normalize_error(:registration, Map.get(stop_meta, :error), status)

    reason = if outcome == :error, do: normalize_reason(:registration, Map.get(stop_meta, :reason), error)

    %{
      action: normalize_action(Map.get(stop_meta, :action, Map.get(context, :action))),
      client_id: resolve_client_id(stop_meta, context),
      error: error,
      outcome: outcome,
      reason: reason,
      status: status
    }
  end

  defp normalize_stop_metadata(:authorization, context, stop_meta) do
    outcome = normalize_outcome(:authorization, Map.get(stop_meta, :outcome))
    disposition = normalize_disposition(Map.get(stop_meta, :disposition))
    status = normalize_status(Map.get(stop_meta, :status), default_authorization_status(outcome, disposition))
    error = if outcome == :error, do: normalize_error(:authorization, Map.get(stop_meta, :error), status)

    reason =
      case outcome do
        :ok -> nil
        :interaction -> normalize_reason(:authorization, Map.get(stop_meta, :reason), nil)
        :error -> normalize_reason(:authorization, Map.get(stop_meta, :reason), error)
      end

    %{
      client_id: resolve_client_id(stop_meta, context),
      disposition: disposition,
      error: error,
      outcome: outcome,
      reason: reason,
      status: status
    }
  end

  defp normalize_exception_metadata(endpoint, context, kind, raw_reason) do
    kind = if kind in [:error, :exit, :throw], do: kind, else: :error
    status = exception_status(kind, raw_reason)
    error = exception_error(kind, raw_reason)
    reason = exception_reason(kind, raw_reason)
    build_exception_metadata(endpoint, context, kind, error, reason, status)
  end

  defp build_exception_metadata(:token, context, kind, error, reason, status) do
    %{
      client_id: sanitize_client_id(Map.get(context, :client_id)),
      error: normalize_error(:token, error, status),
      grant_type: normalize_grant_type(Map.get(context, :grant_type)),
      kind: kind,
      outcome: :exception,
      reason: normalize_reason(:token, reason, error),
      status: normalize_status(status, 500)
    }
  end

  defp build_exception_metadata(:registration, context, kind, error, reason, status) do
    %{
      action: normalize_action(Map.get(context, :action)),
      client_id: sanitize_client_id(Map.get(context, :client_id)),
      error: normalize_error(:registration, error, status),
      kind: kind,
      outcome: :exception,
      reason: normalize_reason(:registration, reason, error),
      status: normalize_status(status, 500)
    }
  end

  defp build_exception_metadata(:authorization, context, kind, error, reason, status) do
    %{
      client_id: sanitize_client_id(Map.get(context, :client_id)),
      error: normalize_error(:authorization, error, status),
      kind: kind,
      outcome: :exception,
      reason: normalize_reason(:authorization, reason, error),
      status: normalize_status(status, 500)
    }
  end

  defp resolve_client_id(stop_meta, context) do
    case Map.fetch(stop_meta, :client_id) do
      {:ok, value} -> sanitize_client_id(value)
      :error -> sanitize_client_id(Map.get(context, :client_id))
    end
  end

  defp resolve_grant_type(stop_meta, context) do
    case Map.fetch(stop_meta, :grant_type) do
      {:ok, value} -> normalize_grant_type(value)
      :error -> normalize_grant_type(Map.get(context, :grant_type))
    end
  end

  defp normalize_action(action) when action in @registration_actions, do: action
  defp normalize_action(_other), do: :create

  defp normalize_disposition(disposition) when disposition in @authorization_dispositions, do: disposition
  defp normalize_disposition(_other), do: :direct

  defp normalize_outcome(:authorization, outcome) when outcome in [:ok, :interaction, :error], do: outcome
  defp normalize_outcome(_endpoint, outcome) when outcome in [:ok, :error], do: outcome
  defp normalize_outcome(_endpoint, _other), do: :error

  defp default_authorization_status(:ok, :redirect), do: 302
  defp default_authorization_status(:ok, _disposition), do: 200
  defp default_authorization_status(:interaction, _disposition), do: 302
  defp default_authorization_status(:error, :redirect), do: 302
  defp default_authorization_status(:error, _disposition), do: 400

  defp normalize_error(endpoint, error, status) when is_atom(error) and not is_nil(error) do
    normalize_error(endpoint, Map.get(@error_atom_to_string, error), status)
  end

  defp normalize_error(:token, error, _status) when error in @token_errors, do: error
  defp normalize_error(:registration, error, _status) when error in @registration_errors, do: error
  defp normalize_error(:authorization, error, _status) when error in @authorization_errors, do: error

  defp normalize_error(:registration, _other, status) when status in 400..499, do: "invalid_client_metadata"
  defp normalize_error(_endpoint, _other, status) when status in 400..499, do: "invalid_request"
  defp normalize_error(_endpoint, _other, _status), do: "server_error"

  defp normalize_reason(:token, reason, _fallback) when reason in @token_reasons, do: reason
  defp normalize_reason(:registration, reason, _fallback) when reason in @registration_reasons, do: reason
  defp normalize_reason(:authorization, reason, _fallback) when reason in @authorization_reasons, do: reason

  defp normalize_reason(_endpoint, _other, fallback_error) when is_binary(fallback_error) do
    Map.get(@error_string_to_atom, fallback_error, :unknown_error)
  end

  defp normalize_reason(_endpoint, _other, _fallback), do: :unknown_error

  defp exception_status(:error, %Plug.BadRequestError{}), do: 400

  defp exception_status(:error, exception) when is_exception(exception) do
    normalize_status(Plug.Exception.status(exception), 500)
  rescue
    _error -> 500
  end

  defp exception_status(_kind, _reason), do: 500

  defp exception_error(:error, %Plug.BadRequestError{}), do: "invalid_request"
  defp exception_error(_kind, _reason), do: "server_error"

  defp exception_reason(:error, %Plug.BadRequestError{}), do: :bad_request
  defp exception_reason(:error, %ArgumentError{}), do: :argument_error
  defp exception_reason(:error, %KeyError{}), do: :key_error
  defp exception_reason(:error, %RuntimeError{}), do: :runtime_error
  defp exception_reason(:error, %FunctionClauseError{}), do: :function_clause_error
  defp exception_reason(:error, %MatchError{}), do: :match_error
  defp exception_reason(:error, %UndefinedFunctionError{}), do: :undefined_function_error
  defp exception_reason(:error, _reason), do: :exception
  defp exception_reason(:exit, _reason), do: :exit
  defp exception_reason(:throw, _reason), do: :throw

  defp endpoint_for_controller(TokenController), do: :token
  defp endpoint_for_controller(RegistrationController), do: :registration
  defp endpoint_for_controller(AuthorizeController), do: :authorization
  defp endpoint_for_controller(_controller), do: nil

  defp normalize_validation_reason({:duplicate_parameter, name}, conn) do
    repeated =
      ([name] ++ Map.get(conn.private, :attesto_phoenix_repeated_parameters, []))
      |> Enum.uniq()

    {:duplicate_parameter, repeated}
  end

  defp normalize_validation_reason(reason, conn) when reason in [:missing_body_analysis, :query_on_post] do
    {reason, Map.get(conn.private, :attesto_phoenix_repeated_parameters, [])}
  end

  defp normalize_validation_reason(_other, conn) do
    {:bad_request, Map.get(conn.private, :attesto_phoenix_repeated_parameters, [])}
  end

  defp validation_start_meta(:token, conn, repeated) do
    grant_type = if "grant_type" not in repeated, do: safe_param(conn, "grant_type")
    %{grant_type: grant_type}
  end

  defp validation_start_meta(:registration, conn, _repeated) do
    %{action: registration_action_for_conn(conn)}
  end

  defp validation_start_meta(:authorization, _conn, _repeated), do: %{}

  defp validation_context(:token, conn, repeated, start_meta) do
    client_id =
      if "client_id" not in repeated do
        safe_param(conn, "client_id") || basic_client_id(conn)
      end

    Map.put(start_meta, :client_id, client_id)
  end

  defp validation_context(:registration, conn, _repeated, start_meta) do
    client_id =
      case conn.path_params do
        %{"client_id" => id} -> sanitize_client_id(id)
        _other -> nil
      end

    Map.put(start_meta, :client_id, client_id)
  end

  defp validation_context(:authorization, conn, repeated, _start_meta) do
    client_id = if "client_id" not in repeated, do: safe_param(conn, "client_id")
    %{client_id: client_id}
  end

  defp registration_action_for_conn(%Plug.Conn{private: %{phoenix_action: action}})
       when action in @registration_actions, do: action

  defp registration_action_for_conn(%Plug.Conn{method: "GET"}), do: :show
  defp registration_action_for_conn(%Plug.Conn{method: "PUT"}), do: :update
  defp registration_action_for_conn(%Plug.Conn{method: "DELETE"}), do: :delete
  defp registration_action_for_conn(_conn), do: :create

  defp safe_param(%Plug.Conn{params: params}, key) when is_map(params) and not is_struct(params) do
    Map.get(params, key)
  end

  defp safe_param(_conn, _key), do: nil
end
