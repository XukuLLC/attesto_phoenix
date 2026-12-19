defmodule AttestoPhoenix.AuthorizationServer.DeviceAuthorization do
  @moduledoc """
  Device authorization request processing (RFC 8628 §3.1 / §3.2), as conn-free
  core.

  Turns an authenticated client and a parsed device-authorization request into
  the RFC 8628 §3.2 response body (`device_code`, `user_code`,
  `verification_uri`, `verification_uri_complete`, `expires_in`, `interval`),
  binding the requested `scope`, the RFC 8707 `resource` indicator(s), and — when
  presented — the RFC 9449 DPoP holder-of-key onto the issued device code. The
  thin `AttestoPhoenix.Controller.DeviceAuthorizationController` parses the
  request off the `Plug.Conn`, authenticates the client (RFC 6749 §2.3), lifts
  the conn facts into a `%Request{}` of plain data, and calls `request/2`.

  ## DPoP for public clients (security)

  A device code travels on a pollable channel with no PKCE backstop and no
  redirect to bind, so a public (`:none`) client's resulting token would be a
  freely-replayable bearer token. Mirroring the public-client refresh-token rule
  (RFC 9449 §5), a public client MUST present a DPoP proof at this endpoint; the
  proof's key is pre-bound to the device code and the token endpoint requires the
  matching proof at redemption. Confidential clients may opt out.
  """

  alias Attesto.{DeviceCode, MapParams, ResourceIndicator, Scope}
  alias Attesto.DeviceCodeStore.ETS
  alias AttestoPhoenix.AuthorizationServer.{DefaultResource, ScopeAuthorization}
  alias AttestoPhoenix.{ClientIdMetadata, Config, DPoP.Adapter, OAuthError}
  alias AttestoPhoenix.Store.ETSOwner

  require Logger

  @error_invalid_request :invalid_request
  @error_invalid_scope :invalid_scope
  @error_invalid_target :invalid_target
  @error_invalid_dpop_proof :invalid_dpop_proof
  @error_invalid_client :invalid_client
  @error_server_error :server_error
  @error_temporarily_unavailable :temporarily_unavailable

  # Match dynamic client registration's scope metadata byte cap (8 KiB) and
  # collection cap (64 tokens) so an unauthenticated/public device request
  # cannot retain oversized scope lists in ETS or PostgreSQL.
  @max_scope_bytes 8_192
  @max_scope_tokens 64

  defmodule Request do
    @moduledoc "Plain-data device-authorization request the controller builds from the conn."
    @enforce_keys [:client]
    defstruct [:client, :client_auth_method, :client_ip, :request_client_id, params: %{}, dpop_input: %{}]

    @type t :: %__MODULE__{
            client: term(),
            client_auth_method: atom() | nil,
            client_ip: String.t() | nil,
            request_client_id: String.t() | nil,
            params: map(),
            dpop_input: map()
          }
  end

  @typedoc "The RFC 8628 §3.2 device-authorization response body (atom keys)."
  @type response :: %{required(atom()) => term()}

  @doc """
  Process a device-authorization request, returning the §3.2 response body or an
  `AttestoPhoenix.OAuthError`.
  """
  @spec request(Config.t(), Request.t()) :: {:ok, response()} | {:error, OAuthError.t()}
  def request(%Config{} = config, %Request{} = request) do
    Config.with_request_config(config, fn -> do_request(config, request) end)
  end

  defp do_request(%Config{} = config, %Request{} = request) do
    %{client: client, params: params} = request

    with {:ok, store} <- require_store(config),
         {:ok, client_id} <- resolve_client_id(config, request),
         {:ok, requested_scope} <- parse_scope(params),
         {:ok, requested_resource} <- validate_resource(params),
         {:ok, requested_resource} <- authorize_resource(config, client, requested_resource),
         {:ok, scope} <- authorize_scope(config, client, requested_scope, requested_resource),
         {:ok, resource, scope} <- resolve_default_resource(config, client, requested_resource, scope),
         {:ok, dpop_jkt} <- resolve_dpop(config, request),
         :ok <- require_dpop_for_public(request, dpop_jkt),
         {:ok, issued} <- issue(store, config, client_id, scope, resource, dpop_jkt) do
      {:ok, response_body(config, issued)}
    end
  end

  # The bound client_id is the host `:client_id` callback's value, falling back
  # to the client id the request authenticated with (so a host that does not wire
  # a `:client_id` callback still works). Absent both, the request is malformed.
  defp resolve_client_id(config, %Request{client: client, request_client_id: presented}) do
    case Config.client_identifier(config, client, presented) do
      id when is_binary(id) and id != "" -> {:ok, id}
      _ -> {:error, error(@error_invalid_client, "the client could not be identified")}
    end
  end

  defp require_store(%Config{} = config) do
    case Config.device_code_store(config) do
      store when is_atom(store) and not is_nil(store) -> {:ok, store}
      _ -> {:error, error(@error_server_error, "device authorization is not configured")}
    end
  end

  # RFC 8628 §3.1: scope is OPTIONAL and space-delimited. Enforce the byte and
  # token-count limits before splitting or running policy checks so oversized
  # inputs are rejected before allocation or storage.
  defp parse_scope(params) do
    case Map.get(params, "scope") do
      nil ->
        {:ok, []}

      value when is_binary(value) and byte_size(value) > @max_scope_bytes ->
        {:error, error(@error_invalid_scope, "scope exceeds maximum length")}

      value when is_binary(value) ->
        tokens = Scope.parse(value)

        cond do
          length(tokens) > @max_scope_tokens ->
            {:error, error(@error_invalid_scope, "scope exceeds maximum token count")}

          Scope.valid_list?(tokens) ->
            {:ok, tokens}

          true ->
            {:error, error(@error_invalid_scope, "scope contains an invalid token")}
        end

      _ ->
        {:error, error(@error_invalid_scope, "scope must be a string")}
    end
  end

  # Reuse the authorization endpoint's scope policy (`ScopeAuthorization.authorize/4`):
  # without a custom `:authorize_scope` callback, this enforces the configured
  # `:scopes_supported` catalog.
  defp authorize_scope(config, client, requested_scope, resources) do
    apply_scope_policy(config, client, requested_scope, resources, &ScopeAuthorization.within_request?/2)
  end

  defp apply_scope_policy(config, client, scope, resources, within?) do
    case ScopeAuthorization.authorize(config, client, scope, resources) do
      {:ok, granted} ->
        if within?.(granted, scope) and length(granted) <= @max_scope_tokens and Scope.valid_list?(granted) do
          {:ok, granted}
        else
          {:error, error(@error_invalid_scope, "the requested scope is not allowed")}
        end

      {:error, :invalid_scope} ->
        {:error, error(@error_invalid_scope, "the requested scope is not allowed")}

      {:error, :invalid_target} ->
        {:error, error(@error_invalid_target, "the resource for this request is not served")}
    end
  end

  # RFC 8707 §2: validate (§2.1) + authorize (§2.2) the requested resource
  # indicator(s) and bind them to the device code, matching the authorize
  # endpoint. A request naming no resource takes the host's
  # `:default_resources_for` choice, authorized the same way; a three-argument
  # scope policy is consulted again with the default resources and may only
  # narrow the previously authorized scope.
  defp authorize_resource(config, client, resources) do
    case ResourceIndicator.authorize(
           resources,
           Config.allowed_resources(config, ClientIdMetadata.host_client(client))
         ) do
      {:ok, authorized} -> {:ok, authorized}
      {:error, :invalid_target} -> {:error, error(@error_invalid_target, "the requested resource is not served")}
    end
  end

  defp resolve_default_resource(config, client, [], scope) do
    with {:ok, [_ | _] = resources} <- DefaultResource.resolve(config, client, [], scope),
         {:ok, authorized} <- authorize_resource(config, client, resources),
         {:ok, final_scope} <- reauthorize_default_scope(config, client, scope, authorized) do
      {:ok, authorized, final_scope}
    else
      {:ok, []} -> {:ok, [], scope}
      {:error, :invalid_target} -> {:error, error(@error_invalid_target, "the resource for this request is not served")}
      {:error, %OAuthError{}} = err -> err
    end
  end

  defp resolve_default_resource(_config, _client, resources, scope), do: {:ok, resources, scope}

  defp reauthorize_default_scope(config, client, scope, resources) do
    case Config.authorize_scope_callback(config) do
      {_callback, 3} -> apply_scope_policy(config, client, scope, resources, &(&1 -- &2 == []))
      {_callback, 2} -> {:ok, scope}
    end
  end

  defp validate_resource(params) do
    case ResourceIndicator.validate(Map.get(params, "resource")) do
      {:ok, resources} ->
        {:ok, resources}

      {:error, :invalid_target} ->
        {:error, error(@error_invalid_target, "resource is not a valid absolute-URI indicator")}
    end
  end

  # RFC 9449: pre-bind a presented DPoP proof's key to the device code (the
  # token endpoint requires the matching proof at redemption). No proof → no
  # binding (subject to the public-client rule below). More than one proof is
  # an ambiguous request (RFC 9449 §4.1).
  defp resolve_dpop(config, %Request{dpop_input: dpop_input}) do
    case Map.get(dpop_input, :dpop_proofs, []) do
      [] ->
        {:ok, nil}

      [proof] ->
        case Adapter.verify_proof(config, proof, dpop_input, http_method_default: "POST") do
          {:ok, %{jkt: jkt}} -> {:ok, jkt}
          {:error, reason} -> {:error, error(@error_invalid_dpop_proof, "invalid DPoP proof: #{inspect(reason)}")}
        end

      _multiple ->
        {:error, error(@error_invalid_dpop_proof, "multiple DPoP proofs")}
    end
  end

  # Security: a public (`:none`) client must sender-constrain its device-issued
  # token (no PKCE/redirect backstop), so it MUST pre-bind a DPoP key here.
  defp require_dpop_for_public(%Request{client_auth_method: :none}, nil),
    do: {:error, error(@error_invalid_client, "a public client must present a DPoP proof for the device grant")}

  defp require_dpop_for_public(_request, _dpop_jkt), do: :ok

  defp issue(store, config, client_id, scope, resource, dpop_jkt) do
    opts = Config.device_authorization(config)

    attrs =
      %{client_id: client_id, scope: scope, resource: resource}
      |> MapParams.put_optional(:dpop_jkt, dpop_jkt)

    issue_opts = [
      ttl: Keyword.get(opts, :code_ttl_seconds),
      user_code_length: Keyword.get(opts, :user_code_length)
    ]

    result = admit_and_issue(store, config, client_id, fn -> DeviceCode.issue(store, attrs, issue_opts) end)

    case result do
      {:ok, issued} ->
        {:ok, issued}

      {:error, :capacity} ->
        Logger.warning(
          "AttestoPhoenix device-code store capacity is exhausted; device authorization request was not stored"
        )

        {:error,
         OAuthError.new(@error_temporarily_unavailable, "device authorization storage is temporarily unavailable",
           status: 503
         )}

      # Could not allocate a unique user_code after retries — a transient
      # capacity condition, not a client error.
      {:error, :user_code_unavailable} ->
        {:error, error(@error_server_error, "could not allocate a user code; retry")}

      {:error, _reason} ->
        {:error, error(@error_invalid_request, "invalid device authorization request")}
    end
  end

  defp admit_and_issue(ETS = store, config, client_id, issue_fun) do
    now = System.system_time(:second)

    ETSOwner.admit_device_code(
      store,
      client_id,
      now,
      config.device_code_max_entries,
      config.device_code_max_entries_per_client,
      issue_fun
    )
  end

  defp admit_and_issue(store, config, client_id, issue_fun) do
    if Code.ensure_loaded?(store) and function_exported?(store, :live_pending_counts, 2) do
      with_admission_lock(store, fn -> issue_below_capacity(store, config, client_id, issue_fun) end)
    else
      issue_fun.()
    end
  end

  # Without the lock, concurrent requests read the same count and all pass.
  defp with_admission_lock(store, fun) do
    if function_exported?(store, :with_admission_lock, 1), do: store.with_admission_lock(fun), else: fun.()
  end

  defp issue_below_capacity(store, config, client_id, issue_fun) do
    case store.live_pending_counts(client_id, System.system_time(:second)) do
      {:ok, %{total: total, client: per_client}}
      when total >= config.device_code_max_entries or per_client >= config.device_code_max_entries_per_client ->
        {:error, :capacity}

      {:ok, %{total: _total, client: _per_client}} ->
        issue_fun.()
    end
  end

  defp response_body(config, %{device_code: device_code, user_code: user_code}) do
    opts = Config.device_authorization(config)
    verification_uri = Config.device_verification_uri(config)

    %{
      device_code: device_code,
      user_code: user_code,
      verification_uri: verification_uri,
      # RFC 8628 §3.3.1: the URI with the user_code embedded for QR/deep-link UX.
      verification_uri_complete: append_user_code(verification_uri, user_code),
      expires_in: Keyword.get(opts, :code_ttl_seconds),
      interval: Keyword.get(opts, :poll_interval_seconds)
    }
  end

  defp append_user_code(verification_uri, user_code) do
    Attesto.URI.put_query_params(verification_uri, [{"user_code", user_code}], replace: ["user_code"])
  end

  defp error(code, description), do: OAuthError.new(code, description, status: 400)
end
