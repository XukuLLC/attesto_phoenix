defmodule AttestoPhoenix.Controller.DeviceVerificationController do
  @moduledoc """
  Device verification page (RFC 8628 §3.3).

  The user-facing leg of the device grant: the user opens
  `GET /oauth/device_verification` (optionally with `?user_code=...` from the
  `verification_uri_complete`), authenticates with the host, confirms the
  `user_code`, and approves or denies. This controller owns the protocol — it
  resolves and normalizes the `user_code`, drives the host login, and performs
  the atomic store transition (`Attesto.DeviceCode.approve/3` / `deny/2`) — while
  the host owns the HTML and the login UI through two callbacks:

    * `:authenticate_device_user` — `(conn -> {:ok, subject} | {:halt, conn})`.
      Establishes the resource owner (the host's session/login). `subject` is a
      map with `:subject` (the `sub`) and optional `:scope` / `:claims`
      (carrying e.g. `acr`/`auth_time` for step-up). `{:halt, conn}` lets the
      host take over the connection to render its login UI.
    * `:render_device_verification` — `(conn, view -> conn)`. Renders the page.
      `view` is a map `%{stage, user_code, pending}` where `stage` is
      `:prompt` (ask the user to enter/confirm the code — `pending` is the
      `Attesto.DeviceCodeStore.pending_view()` or `nil`), `:approved`,
      `:denied`, or `:invalid` (unknown/expired/already-decided code, or a
      request `:authorize_subject_scope` refuses for this user).

  When `:authorize_subject_scope` is configured it applies here as it does at
  the authorization endpoint: `pending.scope` is what the signed-in user may
  grant, and approval grants no more than that.

  ## No auto-approval (RFC 8628 §3.3.1 / §5.4)

  A `user_code` arriving via `verification_uri_complete` is only ever
  pre-filled — approval requires an explicit user POST carrying
  `decision=approve`. The controller never approves from a GET or from the URL
  alone, closing the one-click remote-phishing vector. POST parameters must
  arrive in the body: a non-empty query string is refused with HTTP 400 before
  authentication or approval; an empty `?` is accepted.

  ## Host responsibility: CSRF + session (REQUIRED)

  The approve/deny POST is a state-changing, session-authenticated action. The
  library performs the store transition but does NOT own the browser session or
  CSRF token, so the host MUST mount these routes behind a pipeline that
  enforces CSRF protection (`protect_from_forgery`) and a same-site session —
  otherwise a logged-in victim's browser can be made to POST an attacker's
  `user_code` and approve the attacker's device (a confused-deputy / device
  login CSRF). As a second line of defence the controller answers HTTP 403 to a
  POST whose `Origin` is missing, `null` or not the configured issuer's origin
  (`AttestoPhoenix.Interaction.same_origin_request?/1`), so serve the page from
  that origin and without `Referrer-Policy: no-referrer`, which makes browsers
  send `Origin: null`. The controller additionally requires HTTPS (a credential-bearing
  authorization action must not cross a plain-HTTP hop).
  """

  use AttestoPhoenix.Controller, cors: false, formats: [:html, :json]

  alias Attesto.DeviceCode
  alias Attesto.Scope
  alias AttestoPhoenix.AuthorizationServer.ScopeAuthorization
  alias AttestoPhoenix.{Callback, ClientIdMetadata, Config, Interaction}

  @spec verify(Plug.Conn.t(), map()) :: Plug.Conn.t()
  def verify(conn, params) do
    config = Config.resolve!(conn)

    with :ok <- require_enabled(config),
         :ok <-
           require_https(
             conn,
             config,
             {:error, 400, %{error: "invalid_request", error_description: "TLS required"}}
           ),
         :ok <- require_same_origin(conn),
         {:ok, store} <- require_store(config),
         {:ok, conn, subject} <- authenticate(conn, config) do
      handle(conn, config, store, subject, params)
    else
      {:halt, conn} -> conn
      {:error, status, body} -> conn |> put_status(status) |> json(body)
    end
  end

  # GET (or POST without a decision) shows the confirm prompt; a POST carrying an
  # explicit `decision` performs the approve/deny store transition. The user_code
  # is normalized in the core before any store lookup (fail-closed).
  defp handle(conn, config, store, subject, params) do
    user_code = string_param(params["user_code"])
    decision = string_param(params["decision"])

    case {conn.method, decision} do
      {"POST", "approve"} -> approve(conn, config, store, subject, user_code)
      {"POST", "deny"} -> deny(conn, config, store, user_code)
      _ -> prompt(conn, config, store, subject, user_code)
    end
  end

  defp approve(conn, config, store, subject, user_code) do
    with {:ok, view} <- pending_request(config, store, user_code),
         {:ok, host_scope} <- approved_scope(subject, view.scope),
         {:ok, %{scope: ceiling}} <- apply_subject_ceiling(config, subject, view),
         scope = Enum.filter(host_scope, &(&1 in ceiling)),
         approval = device_approval(subject, scope),
         :ok <- approve_device_code(config, store, user_code, approval) do
      render_stage(conn, config, :approved, user_code, nil)
    else
      {:error, _domain_reason} -> render_stage(conn, config, :invalid, user_code, nil)
    end
  end

  defp device_approval(subject, scope) do
    %{
      subject: Map.get(subject, :subject) || Map.get(subject, :sub),
      scope: scope,
      claims: Map.get(subject, :claims, %{})
    }
  end

  defp approved_scope(subject, pending_scope) do
    scope =
      case Map.fetch(subject, :scope) do
        :error -> pending_scope
        {:ok, value} when is_binary(value) -> Scope.parse(value)
        {:ok, value} -> value
      end

    if is_list(scope) and Enum.all?(scope, &(is_binary(&1) and &1 != "")) and
         Enum.all?(scope, &(&1 in pending_scope)) do
      {:ok, Enum.uniq(scope)}
    else
      {:error, :invalid_scope}
    end
  end

  defp deny(conn, config, store, user_code) do
    case deny_device_code(config, store, user_code) do
      :ok -> render_stage(conn, config, :denied, user_code, nil)
      {:error, _domain_reason} -> render_stage(conn, config, :invalid, user_code, nil)
    end
  end

  # No decision yet: show the confirm screen with the pending request the user is
  # about to authorize (or just the code-entry prompt when no/invalid code).
  defp prompt(conn, config, _store, _subject, nil), do: render_stage(conn, config, :prompt, nil, nil)

  # RFC 8628 §3.5: an expired device code can no longer be approved (approval
  # re-checks expiry in the store), so the page reports it as invalid rather
  # than asking the user to confirm a request that cannot complete. Store
  # lookups do not filter on expiry, so the check is made here.
  defp prompt(conn, config, store, subject, user_code) do
    with {:ok, view} <- lookup_device_code(config, store, user_code),
         :ok <- DeviceCode.decision_available?(view, System.system_time(:second)),
         {:ok, view} <- apply_subject_ceiling(config, subject, view) do
      render_stage(conn, config, :prompt, user_code, view)
    else
      _ -> render_stage(conn, config, :invalid, user_code, nil)
    end
  end

  # The signed-in user's `:authorize_subject_scope` ceiling, as at the
  # authorization endpoint. The prompt shows the narrowed scope and approval
  # grants no more than it. The client is loaded only when a ceiling is set.
  defp apply_subject_ceiling(config, subject, view) do
    with callback when not is_nil(callback) <- Config.authorize_subject_scope_fun(config),
         {:ok, client} <- load_client(config, view.client_id),
         {:ok, scope} <- ScopeAuthorization.authorize_subject(config, client, subject, view.scope, view.resource) do
      {:ok, %{view | scope: scope}}
    else
      nil -> {:ok, view}
      {:error, _reason} = error -> error
    end
  end

  defp load_client(config, client_id) when is_binary(client_id) do
    case ClientIdMetadata.load_host_client(config, client_id) do
      {:ok, client} -> {:ok, client}
      _refused -> {:error, :invalid_client}
    end
  end

  defp load_client(_config, _client_id), do: {:error, :invalid_client}

  defp pending_request(_config, _store, nil), do: {:error, :invalid_user_code}

  defp pending_request(config, store, user_code) do
    with {:ok, view} <- lookup_device_code(config, store, user_code),
         true <- valid_pending_scope?(view),
         :ok <- DeviceCode.decision_available?(view, System.system_time(:second)) do
      {:ok, view}
    else
      :error -> {:error, :not_found}
      {:error, :invalid_user_code} = error -> error
      {:error, :expired} -> {:error, :not_pending}
      {:error, :already_decided} -> {:error, :not_pending}
      false -> device_code_contract_error!(:lookup)
    end
  end

  defp valid_pending_scope?(%{status: :pending, scope: scope}) when is_list(scope), do: true
  defp valid_pending_scope?(%{status: status}) when status in [:approved, :denied, :consumed], do: true
  defp valid_pending_scope?(_view), do: false

  defp lookup_device_code(config, store, user_code) do
    result =
      invoke_device_code!(:lookup, fn ->
        DeviceCode.lookup(store, user_code, device_code_opts(config))
      end)

    case result do
      {:ok, view} ->
        if valid_pending_view?(view), do: {:ok, view}, else: device_code_contract_error!(:lookup)

      :error ->
        :error

      {:error, :invalid_user_code} = error ->
        error

      _unexpected ->
        device_code_contract_error!(:lookup)
    end
  end

  defp valid_pending_view?(%{
         user_code: user_code,
         client_id: client_id,
         scope: scope,
         resource: resource,
         status: status,
         expires_at: expires_at
       }) do
    valid_device_identity?(user_code, client_id) and valid_string_list?(scope) and
      valid_string_list?(resource) and valid_device_status?(status) and valid_expiry?(expires_at)
  end

  defp valid_pending_view?(_view), do: false

  defp valid_device_identity?(user_code, client_id) do
    is_binary(user_code) and user_code != "" and
      (is_nil(client_id) or (is_binary(client_id) and client_id != ""))
  end

  defp valid_string_list?(value), do: is_list(value) and Enum.all?(value, &is_binary/1)
  defp valid_device_status?(status), do: status in [:pending, :approved, :denied, :consumed]
  defp valid_expiry?(expires_at), do: is_integer(expires_at) and expires_at >= 0

  defp approve_device_code(config, store, user_code, approval) do
    result =
      invoke_device_code!(:approve, fn ->
        DeviceCode.approve(store, user_code, approval, device_code_opts(config))
      end)

    case result do
      :ok ->
        :ok

      {:error, reason} = error
      when reason in [:not_found, :already_decided, :expired, :invalid_user_code, :invalid_subject] ->
        error

      _unexpected ->
        device_code_contract_error!(:approve)
    end
  end

  defp deny_device_code(_config, _store, nil), do: {:error, :invalid_user_code}

  defp deny_device_code(config, store, user_code) do
    result =
      invoke_device_code!(:deny, fn ->
        DeviceCode.deny(store, user_code, device_code_opts(config))
      end)

    case result do
      :ok ->
        :ok

      {:error, reason} = error
      when reason in [:not_found, :already_decided, :expired, :invalid_user_code] ->
        error

      _unexpected ->
        device_code_contract_error!(:deny)
    end
  end

  defp device_code_opts(config) do
    [user_code_length: Keyword.fetch!(Config.device_authorization(config), :user_code_length)]
  end

  defp invoke_device_code!(operation, callback) do
    callback.()
  rescue
    _exception -> device_code_contract_error!(operation)
  catch
    _kind, _reason -> device_code_contract_error!(operation)
  end

  defp device_code_contract_error!(operation) do
    call =
      case operation do
        :lookup -> "lookup/2"
        :approve -> "approve/3"
        :deny -> "deny/2"
      end

    raise RuntimeError, "Attesto.DeviceCode.#{call} violated its return contract"
  end

  defp authenticate(conn, config) do
    case config.authenticate_device_user do
      nil ->
        {:error, 500, %{error: "server_error", error_description: "device verification login is not configured"}}

      callback ->
        case Callback.invoke(callback, [conn]) do
          {:ok, subject} when is_map(subject) -> {:ok, conn, subject}
          {:halt, halted} -> {:halt, halted}
          _ -> {:error, 500, %{error: "server_error"}}
        end
    end
  end

  defp render_stage(conn, config, stage, user_code, pending) do
    view = %{stage: stage, user_code: user_code, pending: pending}

    case config.render_device_verification do
      nil -> conn |> put_status(200) |> json(default_body(view))
      callback -> Callback.invoke(callback, [conn, view])
    end
  end

  # When no host renderer is wired, fall back to a minimal JSON body so the
  # endpoint is still functional in tests / API-only deployments.
  defp default_body(%{stage: stage, user_code: user_code}), do: %{stage: stage, user_code: user_code}

  defp require_enabled(config) do
    if Config.device_authorization_enabled?(config),
      do: :ok,
      else: {:error, 404, %{error: "not_found"}}
  end

  # A decision must come from a page on the issuer's origin. Checked before the
  # host's login callback runs, so another site cannot drive it either.
  defp require_same_origin(%{method: "POST"} = conn) do
    if Interaction.same_origin_request?(conn),
      do: :ok,
      else: {:error, 403, %{error: "invalid_request", error_description: "cross-origin request refused"}}
  end

  defp require_same_origin(_conn), do: :ok

  defp require_store(config) do
    case Config.device_code_store(config) do
      store when is_atom(store) and not is_nil(store) -> {:ok, store}
      _ -> {:error, 500, %{error: "server_error", error_description: "device authorization is not configured"}}
    end
  end

  defp string_param(value) when is_binary(value) and value != "", do: value
  defp string_param(_value), do: nil
end
