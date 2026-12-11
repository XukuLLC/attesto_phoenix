defmodule AttestoPhoenix.Controller do
  @moduledoc false

  alias AttestoPhoenix.{AuthorizationRefusal, Config, DuplicateParameterGuard, OAuthError, RequestContext, Telemetry}

  alias AttestoPhoenix.Controller.{
    AuthorizeController,
    CredentialController,
    DeferredCredentialController,
    DeviceVerificationController,
    EndSessionController,
    RegistrationController
  }

  alias AttestoPhoenix.Plug.CORS

  @invalid_encoding_description "request body or parameters are not validly encoded"

  @doc false
  @spec require_https(Plug.Conn.t(), AttestoPhoenix.Config.t(), term()) :: :ok | term()
  def require_https(conn, config, insecure_result) do
    case RequestContext.check_https(conn, config) do
      :ok -> :ok
      {:error, :insecure_transport} -> insecure_result
    end
  end

  @doc false
  def validate_request!(conn, controller, opts \\ []) do
    missing? = DuplicateParameterGuard.body_analysis_missing?(conn)

    case DuplicateParameterGuard.validate_and_forget(conn) do
      {:error, :invalid_parameter_encoding, conn} ->
        refuse_invalid_encoding(conn, controller, opts)

      {:error, reason, conn} ->
        refuse!(conn, controller, reason, "request contains an ambiguous parameter")

      {:ok, conn} ->
        cond do
          missing? ->
            refuse!(
              conn,
              controller,
              :missing_body_analysis,
              "request body validation is unavailable; install AttestoPhoenix.DuplicateParameterGuard.read_body/2 as the endpoint body reader"
            )

          controller in [AuthorizeController, EndSessionController, DeviceVerificationController] and
            conn.method == "POST" and conn.query_string != "" ->
            refuse!(conn, controller, :query_on_post, "interactive POST requests must not contain query parameters")

          true ->
            conn
        end
    end
  end

  defp refuse!(conn, controller, reason, message) do
    if controller == AuthorizeController do
      AuthorizationRefusal.emit(conn, Config.resolve!(conn), "invalid_request", reason)
    end

    Telemetry.emit_request_validation_refusal(conn, controller, reason)

    raise Plug.BadRequestError, message: message
  end

  defp refuse_invalid_encoding(conn, controller, opts) do
    config = maybe_resolve_config(conn)
    conn = apply_validation_cors(conn, Keyword.get(opts, :cors, false))
    error_code = invalid_encoding_error_code(controller)

    Telemetry.emit_request_validation_refusal(
      conn,
      controller,
      :invalid_parameter_encoding,
      Atom.to_string(error_code)
    )

    with_optional_config(config, fn ->
      conn
      |> render_invalid_encoding(controller, config, error_code)
      |> Plug.Conn.halt()
    end)
  end

  defp render_invalid_encoding(conn, AuthorizeController, config, _error_code) do
    AuthorizeController.render_validation_error(
      conn,
      config,
      :invalid_parameter_encoding,
      @invalid_encoding_description
    )
  end

  defp render_invalid_encoding(conn, EndSessionController, config, _error_code) do
    EndSessionController.render_validation_error(conn, config, @invalid_encoding_description)
  end

  defp render_invalid_encoding(conn, _controller, config, error_code) do
    OAuthError.render(
      conn,
      OAuthError.new(error_code, @invalid_encoding_description, status: 400),
      auth_scheme: :none,
      config: config
    )
  end

  defp invalid_encoding_error_code(RegistrationController), do: :invalid_client_metadata
  defp invalid_encoding_error_code(CredentialController), do: :invalid_credential_request
  defp invalid_encoding_error_code(DeferredCredentialController), do: :invalid_credential_request
  defp invalid_encoding_error_code(_controller), do: :invalid_request

  defp apply_validation_cors(conn, true), do: CORS.apply_headers(conn)
  defp apply_validation_cors(conn, cors_opts) when is_list(cors_opts), do: CORS.apply_headers(conn, cors_opts)
  defp apply_validation_cors(conn, _disabled), do: conn

  defp maybe_resolve_config(%Plug.Conn{private: %{attesto_phoenix_config: _}} = conn) do
    Config.resolve!(conn)
  end

  defp maybe_resolve_config(_conn), do: nil

  defp with_optional_config(%Config{} = config, fun), do: Config.with_request_config(config, fun)
  defp with_optional_config(nil, fun), do: fun.()

  @doc false
  defmacro __using__(opts) do
    {cors?, controller_opts} = Keyword.pop(opts, :cors, true)

    apply_cors_ast =
      if cors? do
        quote(do: conn = CORS.apply_headers(conn))
      end

    quote do
      use Phoenix.Controller, unquote(controller_opts)

      import AttestoPhoenix.Controller, only: [require_https: 3]

      alias AttestoPhoenix.Config
      alias AttestoPhoenix.Plug.CORS

      def action(conn, options) do
        case AttestoPhoenix.Controller.validate_request!(conn, __MODULE__, cors: unquote(cors?)) do
          %Plug.Conn{halted: true} = conn ->
            conn

          conn ->
            config = Config.resolve!(conn)

            unquote(apply_cors_ast)

            Config.with_request_config(config, fn ->
              super(conn, options)
            end)
        end
      end
    end
  end
end
