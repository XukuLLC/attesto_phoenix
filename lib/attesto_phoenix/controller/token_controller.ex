defmodule AttestoPhoenix.Controller.TokenController do
  @moduledoc """
  OAuth 2.0 token endpoint (RFC 6749 §3.2).

  Handles `POST /oauth/token`. This module owns the HTTP and protocol-framing
  concerns only: it resolves the host `%AttestoPhoenix.Config{}`, applies the
  no-store cache headers (RFC 7234 §5.2), authenticates the client (RFC 6749
  §2.3), lifts the request and the relevant conn facts into a plain
  `AttestoPhoenix.AuthorizationServer.Token.Request`, calls the conn-free core
  `AttestoPhoenix.AuthorizationServer.Token.issue/2`, emits the audit events the
  core returns as data, and renders the RFC 6749 §5.1 success body or the
  RFC 6749 §5.2 error body. It carries no business-domain logic; every grant,
  claim, and policy decision lives in the core or behind a
  `AttestoPhoenix.Config` callback.

  ## Grant types

    * `authorization_code` (RFC 6749 §4.1.3) with mandatory PKCE (RFC 7636).
    * `refresh_token` (RFC 6749 §6) with rotation and reuse detection
      (RFC 6749 §10.4, OAuth 2.0 Security BCP).
    * `client_credentials` (RFC 6749 §4.4).
    * OAuth token exchange (RFC 8693).

  ## Client authentication

  Accepts HTTP Basic credentials (RFC 6749 §2.3.1, RFC 7617), request-body
  credentials (RFC 6749 §2.3.1), `private_key_jwt` assertions (RFC 7523 / OIDC
  Core §9), and Client Attestation JWT + PoP header pairs. Presenting more than
  one client-authentication method is rejected (RFC 6749 §2.3). Confidential
  clients must authenticate; a client identified without a secret/assertion is
  admitted only when the host's `:client_public?` callback marks it public, in
  which case it relies on PKCE (RFC 7636) instead.

  ## Responses

  Success renders the RFC 6749 §5.1 body; failure renders the RFC 6749 §5.2
  error body. Both carry no-store cache headers (RFC 7234 §5.2) so credentials
  are never cached by an intermediary. A `use_dpop_nonce` error carries the
  fresh `DPoP-Nonce` header (RFC 9449 §8) verbatim in its `:headers`.

  ## Configuration

  All host policy is resolved through `AttestoPhoenix.Config`; nothing is
  hardcoded here. See `AttestoPhoenix.AuthorizationServer.Token` for the
  grant/claim policy callbacks the core reads, and `AttestoPhoenix.Config` for
  the authoritative definitions and defaults.
  """

  use AttestoPhoenix.Controller, formats: [:json]

  import Plug.Conn

  alias AttestoPhoenix.AuthorizationServer.SenderConstraint
  alias AttestoPhoenix.AuthorizationServer.Token
  alias AttestoPhoenix.AuthorizationServer.Token.Request
  alias AttestoPhoenix.{ClientAuthentication, Config, Event, OAuthError, RequestContext, Telemetry}
  alias AttestoPhoenix.ClientAuthentication.ErrorContext
  alias AttestoPhoenix.Controller.QueryParameterGuard
  alias Plug.Conn.Unfetched

  require Logger

  # RFC 6749 §5.2 / RFC 9449 §5 error codes the framing layer raises before the
  # core runs, held as the atoms `OAuthError.new/3` requires (no string round-trip).
  @error_invalid_request :invalid_request
  @error_invalid_dpop_proof :invalid_dpop_proof

  @accepted_content_types ~w(application/x-www-form-urlencoded application/json)

  # RFC 9449 §4.1: the DPoP proof request header read off the conn and passed
  # to the core as data.
  @dpop_request_header "dpop"

  # RFC 9449 §4.2: the token endpoint is reached by POST, so the proof's `htm`
  # claim must equal this.
  @http_method_post "POST"

  @doc """
  Token endpoint action (RFC 6749 §3.2).

  Authenticates the client, delegates the grant to the core, emits the returned
  audit events, and renders either the RFC 6749 §5.1 success body or an
  RFC 6749 §5.2 error. Every response carries no-store cache headers
  (RFC 7234 §5.2).
  """
  @spec create(Plug.Conn.t(), map()) :: Plug.Conn.t()
  def create(conn, params) do
    body_params = request_body_params(conn, params)

    start_meta = %{
      grant_type: optional_param(body_params, "grant_type"),
      client_id: optional_param(body_params, "client_id") || Telemetry.basic_client_id(conn)
    }

    Telemetry.span(:token, start_meta, fn ->
      config = Config.resolve!(conn)
      conn = OAuthError.no_store(conn, config)

      with :ok <- require_token_content_type(conn),
           :ok <- QueryParameterGuard.reject(conn),
           :ok <- reject_multiple_dpop_proofs(conn) do
        create_transport_checked(config, conn, params)
      else
        {:error, :query_parameters_not_allowed} ->
          err = OAuthError.with_reason(QueryParameterGuard.error(), :query_parameters_not_allowed)
          deny(config, conn, body_params, nil, err)

        {:error, %OAuthError{} = err} ->
          deny(config, conn, body_params, nil, err)
      end
    end)
  end

  defp require_token_content_type(conn) do
    case token_content_type(conn) do
      content_type when content_type in @accepted_content_types ->
        :ok

      nil ->
        {:error, error(@error_invalid_request, "missing Content-Type", reason: :missing_content_type)}

      content_type ->
        {:error,
         error(@error_invalid_request, unsupported_content_type_description(content_type),
           reason: :unsupported_content_type
         )}
    end
  end

  # The header value is echoed only when it is a syntactically valid media type
  # (RFC 9110 §8.3.1 `type "/" subtype`, both RFC 9110 §5.6.2 tokens). Token
  # characters all fall inside the RFC 6749 §5.2 `error_description` set, while
  # an arbitrary header value can carry bytes outside it, including invalid
  # UTF-8 that cannot be encoded into the JSON error body at all.
  defp unsupported_content_type_description(content_type) do
    if Regex.match?(~r/\A[!#$%&'*+.^_`|~0-9a-z-]+\/[!#$%&'*+.^_`|~0-9a-z-]+\z/, content_type) do
      "unsupported token request Content-Type: #{content_type}"
    else
      "unsupported token request Content-Type"
    end
  end

  defp token_content_type(conn) do
    case get_req_header(conn, "content-type") do
      [content_type | _] ->
        content_type
        |> String.split(";", parts: 2)
        |> hd()
        |> String.trim()
        |> String.downcase()

      [] ->
        nil
    end
  end

  # RFC 9449 §4.3: a token request carries at most one DPoP proof JWT. More than
  # one `DPoP` header field is rejected outright rather than processed - the
  # server must not silently pick one proof when several are presented (a header
  # smuggled past an intermediary could otherwise select an attacker's proof).
  defp reject_multiple_dpop_proofs(conn) do
    case get_req_header(conn, @dpop_request_header) do
      [_, _ | _] ->
        {:error, error(@error_invalid_dpop_proof, "Multiple DPoP proof JWTs in request", reason: :multiple_dpop_proofs)}

      _ ->
        :ok
    end
  end

  defp create_transport_checked(config, conn, params) do
    case RequestContext.check_https(conn, config) do
      :ok ->
        create_checked(config, conn, params)

      {:error, :insecure_transport} ->
        # RFC 6749 §3.2 / §10.1: the token endpoint requires TLS.
        deny(config, conn, params, nil, error(@error_invalid_request, "TLS required", reason: :insecure_transport))
    end
  end

  # An unparsed body (e.g. a denied unsupported Content-Type) leaves
  # `body_params` an `%Unfetched{}` struct. A struct IS a map, so the
  # `is_map/1` clause below would let it through and a later key access would
  # raise `Unfetched`; fall back to the action params instead.
  defp request_body_params(%Plug.Conn{body_params: %Unfetched{}}, fallback), do: fallback
  defp request_body_params(%Plug.Conn{body_params: params}, _fallback) when is_map(params), do: params

  defp create_checked(config, conn, params) do
    case authenticate_client(config, conn, params) do
      {:ok, %ClientAuthentication.Result{} = result} ->
        Telemetry.put_context(:token, %{client_id: result.client_id})
        create_authenticated(config, conn, params, result)

      {:error, %OAuthError{} = err, %ErrorContext{} = context} ->
        Telemetry.put_context(:token, %{client_id: context.client_id})
        # Authenticate before consulting grant state. This preserves the token
        # endpoint's generic client-authentication failure and avoids exposing
        # whether an attacker-supplied authorization code is DPoP-bound.
        deny(config, conn, params, context.client_id, err)
    end
  end

  defp create_authenticated(config, conn, params, %ClientAuthentication.Result{} = result) do
    case fetch_grant_type(params) do
      {:ok, grant_type} ->
        Telemetry.put_context(:token, %{grant_type: grant_type})
        issue(config, conn, params, result, grant_type)

      {:error, %OAuthError{} = err} ->
        # A valid client without a grant_type: the core never runs, so the
        # framing layer emits the denial event (the resolved client's id is
        # known, but no grant_type was parsed).
        deny(config, conn, params, result.client_id, err)
    end
  end

  defp issue(config, conn, params, %ClientAuthentication.Result{} = result, grant_type) do
    request = build_request(config, conn, params, result, grant_type)

    case Token.issue(config, request) do
      {:ok, response, events} ->
        emit_all(config, events)

        conn =
          conn
          |> put_status(:ok)
          |> json(response)

        {conn,
         %{
           outcome: :ok,
           grant_type: grant_type,
           client_id: result.client_id,
           status: conn.status || 200
         }}

      {:error, %OAuthError{} = err, events} ->
        emit_all(config, events)
        conn = render_error(conn, config, err)

        {conn,
         %{
           outcome: :error,
           grant_type: grant_type,
           error: err.error,
           reason: err.reason || err.error,
           client_id: result.client_id,
           status: conn.status || err.status
         }}
    end
  end

  # ── Request building (conn -> data) ──────────────────────────────────────

  # Lift the request and the conn facts the core needs into a plain
  # `Token.Request`. The sender-constraint input (RFC 9449 / RFC 8705) is parsed
  # off the conn here; the core reads only this data. `client_ip` and the
  # authenticated `client_id` are carried for token claims and audit events.
  defp build_request(config, conn, params, %ClientAuthentication.Result{} = result, grant_type) do
    %Request{
      config: config,
      client: result.client,
      client_auth_method: result.method,
      grant_type: grant_type,
      params: params,
      sender_constraint_input: sender_constraint_input(config, conn),
      client_ip: RequestContext.client_ip(conn, config),
      request_client_id: result.client_id,
      attestation_jkt: result.attestation_jkt
    }
  end

  defp sender_constraint_input(config, conn) do
    %{
      dpop_proof: first_dpop_proof(conn),
      mtls_cert_der: RequestContext.cert_der(conn, config),
      http_uri:
        RequestContext.canonical_url(
          conn,
          config,
          Config.token_endpoint_url(config),
          "token_endpoint"
        ),
      http_method: @http_method_post
    }
  end

  defp first_dpop_proof(conn) do
    case get_req_header(conn, @dpop_request_header) do
      [proof | _] -> proof
      _ -> nil
    end
  end

  # ── Client authentication (RFC 6749 §2.3) ────────────────────────────────

  # RFC 6749 §2.3: client authentication is delegated to the conn-free core
  # `AttestoPhoenix.ClientAuthentication`, shared with the PAR endpoint. The
  # token endpoint's policy: a body `client_id` without a secret is the
  # public-client path (RFC 6749 §2.1), so `allow_public: true`; the client
  # assertion audience is derived from trusted `Config` (never the request `Host`).
  # RFC 7523 §3: the assertion `aud` MUST identify the authorization server.
  # `Config.client_assertion_audiences/1` accepts the issuer identifier alone by
  # default (RFC 10070 §4, FAPI 2.0 Security Profile Final
  # §5.3.2.1). The token endpoint URL also names THIS server, but it is the
  # value the 2025 audience-injection attack (CVE-2025-27370 / CVE-2025-27371)
  # exploits: a malicious AS publishes this server's token endpoint URL as one of
  # its own endpoints, the client signs an assertion audienced to it, and the
  # malicious AS replays it here. The issuer cannot be republished that way. A
  # profile that still audiences assertions to the endpoint URL (FAPI-CIBA ID1
  # test plans) must list it explicitly. The assertion lifetime is limited to 300
  # seconds by the shared endpoint policy.
  defp authenticate_client(config, conn, params) do
    case ClientAuthentication.authenticate_request_with_context(conn, params, config, :token) do
      {:ok, %ClientAuthentication.Result{} = result} ->
        {:ok, result}

      {:error, %OAuthError{} = err, %ErrorContext{} = context} ->
        {:error, token_endpoint_client_auth_error(config, err, context), context}
    end
  end

  # RFC 6749 §5.2: `invalid_client` caused by an `Authorization`-header client
  # authentication attempt is rendered as 401 with a matching challenge. Body
  # credentials and absent credentials stay the ordinary 400 `invalid_client`.
  defp token_endpoint_client_auth_error(config, %OAuthError{error: :invalid_client} = err, %ErrorContext{
         authorization_scheme: scheme
       })
       when is_binary(scheme) do
    %{
      err
      | status: 401,
        headers: OAuthError.put_www_authenticate_header(err.headers, client_auth_challenge(config, scheme))
    }
  end

  defp token_endpoint_client_auth_error(_config, %OAuthError{} = err, _context), do: err

  defp client_auth_challenge(%Config{basic_realm: realm}, scheme) do
    # `:basic_realm` is typed `String.t()` and defaults to "OAuth", so it is
    # always a binary - no nil fallback is needed (and dialyzer flags one as dead).
    OAuthError.format_challenge(scheme, realm: realm)
  end

  defp fetch_grant_type(%{"grant_type" => gt}) when is_binary(gt) and gt != "", do: {:ok, gt}

  defp fetch_grant_type(_params),
    do: {:error, error(@error_invalid_request, "missing grant_type", reason: :missing_grant_type)}

  # ── Audit / telemetry ────────────────────────────────────────────────────

  # The core returns audit events as data; the controller emits them. A
  # framing-layer denial (TLS, client auth, missing grant_type) never reaches
  # the core, so the controller builds that one denial event itself.
  defp emit_all(config, events) do
    Enum.each(events, &Event.dispatch(Config.on_event_fun(config), &1))
  end

  # Build and emit the RFC 6749 §5.2 denial event for a framing-layer failure,
  # then render the error. Mirrors the core's denial event for the fields a
  # pre-core failure can know: there is no resolved grant_type for a missing-
  # grant or client-auth failure, and the client may be unauthenticated.
  defp deny(config, conn, params, authenticated_client_id, %OAuthError{} = err) do
    code = Atom.to_string(err.error)
    client_id = denial_client_id(conn, params, authenticated_client_id)
    grant_type = optional_param(params, "grant_type")

    Event.emit(config, :token_denied, %{
      client_id: client_id,
      scope: optional_param(params, "scope"),
      grant_type: grant_type,
      result: code,
      metadata:
        %{
          client_ip: RequestContext.client_ip(conn, config),
          client_id: client_id,
          reason: err.error,
          error: code,
          error_description: err.error_description,
          http_status: err.status
        }
        |> Map.merge(sender_constraint_audit_metadata(config, conn))
        |> Enum.reject(fn {key, value} -> key != :cnf and is_nil(value) end)
        |> Map.new()
    })

    conn = render_error(conn, config, err)

    {conn,
     %{
       outcome: :error,
       grant_type: grant_type,
       error: err.error,
       reason: err.reason || err.error,
       client_id: client_id,
       status: conn.status || err.status
     }}
  end

  defp denial_client_id(_conn, _params, client_id) when is_binary(client_id) and client_id != "", do: client_id
  defp denial_client_id(conn, params, _unknown), do: request_client_id(conn, params)

  defp request_client_id(conn, params), do: optional_param(params, "client_id") || basic_client_id(conn)

  defp basic_client_id(conn) do
    with ["Basic " <> encoded] <- get_req_header(conn, "authorization"),
         {:ok, decoded} <- Base.decode64(encoded),
         [client_id, _secret] <- String.split(decoded, ":", parts: 2) do
      URI.decode_www_form(client_id)
    else
      _ -> nil
    end
  end

  defp sender_constraint_audit_metadata(config, conn) do
    SenderConstraint.audit_metadata(config, sender_constraint_input(config, conn))
  end

  # ── Rendering (RFC 6749 §5.2) ────────────────────────────────────────────

  defp render_error(conn, config, %OAuthError{} = err) do
    # RFC 6749 §5.2 keeps the wire body terse (a code, an optional description),
    # which makes an opaque `invalid_request` / `invalid_scope` 400 hard to
    # diagnose from the response alone. Surface the resolved code + description in
    # the log at the single render boundary so a host operator can tell e.g.
    # `invalid_scope` from `invalid_grant` without reading the source — at
    # `:debug`, so a 4xx under load is never prod log noise (the structured
    # `:token_denied` event carries the same reason for hosts that want it louder).
    Logger.debug(fn ->
      "token endpoint denied (#{err.status}): #{err.error}" <>
        if(err.error_description, do: " — #{err.error_description}", else: "")
    end)

    OAuthError.render(conn, err, auth_scheme: :from_error_context, config: config)
  end

  # The single error value the controller raises at the framing edge is an
  # `%AttestoPhoenix.OAuthError{}` (the shape the core and the
  # `ClientAuthentication` core also return). `code` is a compile-time
  # RFC 6749 §5.2 error-code atom passed straight to `OAuthError.new/3`.
  defp error(code, description, opts) do
    OAuthError.new(code, description, status: 400, reason: Keyword.get(opts, :reason))
  end

  defp optional_param(params, key) do
    case params[key] do
      value when is_binary(value) and value != "" -> value
      _ -> nil
    end
  end
end
