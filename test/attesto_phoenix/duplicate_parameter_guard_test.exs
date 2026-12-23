defmodule AttestoPhoenix.DuplicateParameterGuardTest do
  use ExUnit.Case, async: true

  import Plug.Conn

  alias AttestoPhoenix.Config

  alias AttestoPhoenix.Controller.{
    AuthorizeController,
    CredentialController,
    DeferredCredentialController,
    EndSessionController,
    PARController,
    RegistrationController,
    TokenController
  }

  alias AttestoPhoenix.DuplicateParameterGuard
  alias Plug.Conn.WrapperError
  alias Plug.Parsers.ParseError
  alias Plug.Parsers.RequestTooLargeError

  defmodule ProbeController do
    use AttestoPhoenix.Controller, formats: [:json]

    def show(conn, _params), do: Plug.Conn.send_resp(conn, 204, "")
  end

  defmodule ChunkedReader do
    @moduledoc false

    def put_chunks(conn, chunks), do: Plug.Conn.put_private(conn, __MODULE__, chunks)

    def read_body(conn, _opts) do
      case Map.fetch!(conn.private, __MODULE__) do
        [last] -> {:ok, last, drop_chunks(conn)}
        [chunk | rest] -> {:more, chunk, Plug.Conn.put_private(conn, __MODULE__, rest)}
      end
    end

    defp drop_chunks(conn) do
      %{conn | private: Map.delete(conn.private, __MODULE__)}
    end
  end

  def capture_missing_analysis(_event, measurements, metadata, owner) do
    if self() == owner, do: send(owner, {:missing_analysis, measurements, metadata})
  end

  defp capture_missing_analysis do
    id = {__MODULE__, make_ref()}

    :ok =
      :telemetry.attach(
        id,
        [:attesto_phoenix, :oauth_body_guard, :missing_analysis],
        &__MODULE__.capture_missing_analysis/4,
        self()
      )

    on_exit(fn -> :telemetry.detach(id) end)
  end

  defp controller_config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          keystore: __MODULE__.Keystore,
          repo: __MODULE__.Repo,
          audience: "https://api.example",
          load_client: fn _ -> {:error, :not_found} end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _, _ -> false end,
          load_principal: fn _ -> {:error, :not_found} end
        ],
        overrides
      )
    )
  end

  defp parse_form(conn, body_reader \\ {DuplicateParameterGuard, :read_body, []}) do
    opts =
      Plug.Parsers.init(
        parsers: [:urlencoded],
        pass: ["*/*"],
        body_reader: body_reader
      )

    Plug.Parsers.call(conn, opts)
  end

  defp parse_json(conn, body_reader \\ {DuplicateParameterGuard, :read_body, []}) do
    opts =
      Plug.Parsers.init(
        parsers: [:json],
        pass: ["*/*"],
        json_decoder: JSON,
        body_reader: body_reader
      )

    Plug.Parsers.call(conn, opts)
  end

  test "missing form analysis emits only bounded diagnostic metadata" do
    capture_missing_analysis()

    conn =
      Plug.Test.conn(:post, "/oauth/token?client_id=private-id", "client_secret=private-secret")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form({Plug.Conn, :read_body, []})

    assert DuplicateParameterGuard.body_analysis_missing?(conn)
    assert {:ok, _} = DuplicateParameterGuard.validate_and_forget(conn)
    assert_receive {:missing_analysis, %{count: 1}, metadata}
    assert metadata == %{format: :urlencoded, method: "POST"}
  end

  test "missing JSON analysis emits bounded diagnostics" do
    capture_missing_analysis()

    conn =
      Plug.Test.conn(:post, "/oauth/register", ~s({"client_name":"private-name"}))
      |> put_req_header("content-type", "application/json")
      |> parse_json({Plug.Conn, :read_body, []})

    assert {:ok, _} = DuplicateParameterGuard.validate_and_forget(conn)
    assert_receive {:missing_analysis, %{count: 1}, %{format: :json, method: "POST"}}
  end

  test "configured JSON reader records the mandatory controller analysis" do
    capture_missing_analysis()
    metadata = %{"client_name" => "example", "metadata" => %{"labels" => ["first", "second"]}}

    for _attempt <- 1..2 do
      conn =
        Plug.Test.conn(:post, "/oauth/register", JSON.encode!(metadata))
        |> put_req_header("content-type", "application/json")
        |> parse_json()
        |> put_private(:attesto_phoenix_config, controller_config())

      assert conn.body_params == metadata
      assert conn.private[:attesto_phoenix_duplicate_parameter_analysis] == %{format: :json}
      refute DuplicateParameterGuard.body_analysis_missing?(conn)
      refute Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_chunks)

      assert %{status: 204} = cleaned = ProbeController.call(conn, :show)
      refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
      refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
    end

    refute_received {:missing_analysis, _, _}
  end

  test "malformed JSON records invalid encoding and retains Plug decoder rejection" do
    capture_missing_analysis()
    body = ~s({"client_name":)

    conn =
      Plug.Test.conn(:post, "/oauth/register", body)
      |> put_req_header("content-type", "application/json")

    assert {:ok, ^body, analyzed} = DuplicateParameterGuard.read_body(conn, [])
    assert analyzed.private[:attesto_phoenix_duplicate_parameter_analysis] == %{error: :invalid_parameter_encoding}
    refute DuplicateParameterGuard.body_analysis_missing?(analyzed)
    assert {:error, :invalid_parameter_encoding, cleaned} = DuplicateParameterGuard.validate_and_forget(analyzed)
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
    refute_received {:missing_analysis, _, _}

    assert_raise ParseError, fn -> parse_json(conn) end
  end

  defmodule LenientJSONDecoder do
    @moduledoc false
    def decode!(_body), do: %{"client_name" => "example"}
  end

  test "bodies OTP JSON rejects are refused by the guard even under a lenient Plug decoder" do
    capture_missing_analysis()

    lenient_parser =
      Plug.Parsers.init(
        parsers: [:json],
        pass: ["*/*"],
        json_decoder: LenientJSONDecoder,
        body_reader: {DuplicateParameterGuard, :read_body, []}
      )

    for body <- [
          "",
          ~s({"client_name":),
          ~s({"client_name":"a","client_name":"b",}),
          <<0xEF, 0xBB, 0xBF>> <> ~s({"client_name":"a","client_name":"b"}),
          ~s({"client_name":"a"}{"client_name":"b"}),
          <<"{", 0xFF, "}">>
        ] do
      conn =
        Plug.Test.conn(:post, "/oauth/register", body)
        |> put_req_header("content-type", "application/json")
        |> Plug.Parsers.call(lenient_parser)
        |> put_private(:attesto_phoenix_config, controller_config())

      expected_body_params = if body == "", do: %{}, else: %{"client_name" => "example"}
      assert conn.body_params == expected_body_params
      refute DuplicateParameterGuard.body_analysis_missing?(conn)

      assert {:error, :invalid_parameter_encoding, cleaned} =
               DuplicateParameterGuard.validate_and_forget(conn)

      refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)

      refused = ProbeController.call(conn, :show)
      assert refused.status == 400
      assert refused.halted
      refute Map.has_key?(refused.private, :attesto_phoenix_duplicate_parameter_analysis)

      response = JSON.decode!(refused.resp_body)
      assert response["error"] == "invalid_request"
      assert is_binary(response["error_description"])
      refute response["error_description"] =~ "ambiguous"
    end

    refute_received {:missing_analysis, _, _}
  end

  test "invalid JSON bodies render each endpoint's 400 error without raising" do
    owner = self()

    config =
      controller_config(
        registration_enabled: true,
        consent: fn _conn, _request, subject -> {:consented, subject} end,
        register_client: fn attrs ->
          send(owner, {:unexpected_registration, attrs})
          {:ok, attrs}
        end,
        load_client: fn client_id ->
          send(owner, {:unexpected_client_lookup, client_id})
          {:error, :not_found}
        end,
        on_event: fn event ->
          send(owner, {:event, event})
        end
      )

    lenient_parser =
      Plug.Parsers.init(
        parsers: [:json],
        pass: ["*/*"],
        json_decoder: LenientJSONDecoder,
        body_reader: {DuplicateParameterGuard, :read_body, []}
      )

    for {body, parser_fun} <- [
          {"", &parse_json/1},
          {~s({"client_name":"a","client_name":"b",}), &Plug.Parsers.call(&1, lenient_parser)},
          {<<0xEF, 0xBB, 0xBF>> <> ~s({"client_name":"a"}), &Plug.Parsers.call(&1, lenient_parser)}
        ] do
      for {controller, action, path, expected_error} <- [
            {RegistrationController, :create, "/oauth/register", "invalid_client_metadata"},
            {TokenController, :create, "/oauth/token", "invalid_request"},
            {PARController, :create, "/oauth/par", "invalid_request"},
            {CredentialController, :create, "/oauth/credential", "invalid_credential_request"},
            {DeferredCredentialController, :create, "/oauth/deferred_credential", "invalid_credential_request"}
          ] do
        refused =
          Plug.Test.conn(:post, path, body)
          |> Map.put(:scheme, :https)
          |> put_req_header("content-type", "application/json")
          |> parser_fun.()
          |> put_private(:attesto_phoenix_config, config)
          |> controller.call(action)

        assert refused.status == 400
        assert refused.halted
        assert get_resp_header(refused, "cache-control") == ["no-store"]
        refute Map.has_key?(refused.private, :attesto_phoenix_duplicate_parameter_analysis)

        response = JSON.decode!(refused.resp_body)
        assert response["error"] == expected_error
        assert is_binary(response["error_description"])
        refute response["error_description"] =~ "ambiguous"
      end
    end

    # AuthorizeController renders a direct 400 (JSON or HTML) and emits an authorization_failed event.
    auth_json =
      Plug.Test.conn(:post, "/oauth/authorize", "")
      |> Map.put(:scheme, :https)
      |> put_req_header("content-type", "application/json")
      |> parse_json()
      |> put_private(:attesto_phoenix_config, config)
      |> AuthorizeController.call(:authorize)

    assert auth_json.status == 400
    assert auth_json.halted
    auth_json_body = JSON.decode!(auth_json.resp_body)
    assert auth_json_body["error"] == "invalid_request"
    refute auth_json_body["error_description"] =~ "ambiguous"

    assert_received {:event,
                     %{
                       name: :authorization_failed,
                       result: "invalid_request",
                       metadata: %{reason: :invalid_parameter_encoding}
                     }}

    auth_html =
      Plug.Test.conn(:post, "/oauth/authorize", "")
      |> Map.put(:scheme, :https)
      |> put_req_header("content-type", "application/json")
      |> put_req_header("accept", "text/html")
      |> parse_json()
      |> put_private(:attesto_phoenix_config, config)
      |> AuthorizeController.call(:authorize)

    assert auth_html.status == 400
    assert auth_html.halted
    assert get_resp_header(auth_html, "content-type") |> hd() =~ "text/html"
    assert auth_html.resp_body =~ "invalid_request"
    refute auth_html.resp_body =~ "ambiguous"

    assert_received {:event,
                     %{
                       name: :authorization_failed,
                       result: "invalid_request",
                       metadata: %{reason: :invalid_parameter_encoding}
                     }}

    # EndSessionController renders a 400 negotiated error on invalid encoding.
    end_session_json =
      Plug.Test.conn(:post, "/oauth/logout", "")
      |> Map.put(:scheme, :https)
      |> put_req_header("content-type", "application/json")
      |> parse_json()
      |> put_private(:attesto_phoenix_config, config)
      |> EndSessionController.call(:end_session)

    assert end_session_json.status == 400
    assert end_session_json.halted
    end_session_body = JSON.decode!(end_session_json.resp_body)
    assert end_session_body["error"] == "invalid_request"
    refute end_session_body["error_description"] =~ "ambiguous"

    end_session_html =
      Plug.Test.conn(:post, "/oauth/logout", "")
      |> Map.put(:scheme, :https)
      |> put_req_header("content-type", "application/json")
      |> put_req_header("accept", "text/html")
      |> parse_json()
      |> put_private(:attesto_phoenix_config, config)
      |> EndSessionController.call(:end_session)

    assert end_session_html.status == 400
    assert end_session_html.halted
    assert get_resp_header(end_session_html, "content-type") |> hd() =~ "text/html"
    assert end_session_html.resp_body =~ "invalid_request"
    refute end_session_html.resp_body =~ "ambiguous"

    refute_received {:unexpected_registration, _}
    refute_received {:unexpected_client_lookup, _}
  end

  test "complete analysis and requests without analyzable bodies do not emit missing diagnostics" do
    capture_missing_analysis()

    parsed =
      Plug.Test.conn(:post, "/oauth/token", "grant_type=client_credentials")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form()

    for conn <- [
          parsed,
          Plug.Test.conn(:get, "/oauth/authorize"),
          Plug.Test.conn(:post, "/oauth/token", "")
        ] do
      refute DuplicateParameterGuard.body_analysis_missing?(conn)
      assert {:ok, _} = DuplicateParameterGuard.validate_and_forget(conn)
    end

    refute_received {:missing_analysis, _, _}
  end

  test "required controller policy rejects parsed bodies without the configured reader" do
    for {content_type, body, parser} <- [
          {"application/x-www-form-urlencoded", "grant_type=client_credentials", &parse_form/2},
          {"application/json", ~s({"client_name":"example"}), &parse_json/2}
        ] do
      conn =
        Plug.Test.conn(:post, "/oauth/token", body)
        |> put_req_header("content-type", content_type)
        |> parser.({Plug.Conn, :read_body, []})
        |> put_private(:attesto_phoenix_config, controller_config())

      error = assert_raise WrapperError, fn -> ProbeController.call(conn, :show) end

      assert %Plug.BadRequestError{
               message:
                 "request body validation is unavailable; install AttestoPhoenix.DuplicateParameterGuard.read_body/2 as the endpoint body reader"
             } = error.reason
    end
  end

  test "controller refuses missing analysis and accepts the reader" do
    for {policy, reader} <- [
          {:observe, {Plug.Conn, :read_body, []}},
          {:required, {DuplicateParameterGuard, :read_body, []}}
        ] do
      conn =
        Plug.Test.conn(:post, "/oauth/token", "grant_type=client_credentials")
        |> put_req_header("content-type", "application/x-www-form-urlencoded")
        |> parse_form(reader)
        |> put_private(:attesto_phoenix_config, controller_config())

      if policy == :observe do
        error = assert_raise WrapperError, fn -> ProbeController.call(conn, :show) end
        assert %Plug.BadRequestError{} = error.reason
      else
        assert %{status: 204} = ProbeController.call(conn, :show)
      end
    end
  end

  test "required policy refuses collapsed multipart fields even with the configured body reader" do
    capture_missing_analysis()

    body =
      [
        "--request-boundary\r\n",
        "Content-Disposition: form-data; name=\"client_id\"\r\n\r\n",
        "first\r\n",
        "--request-boundary\r\n",
        "Content-Disposition: form-data; name=\"client_id\"\r\n\r\n",
        "second\r\n",
        "--request-boundary--\r\n"
      ]
      |> IO.iodata_to_binary()

    parser =
      Plug.Parsers.init(
        parsers: [:multipart],
        pass: ["*/*"],
        body_reader: {DuplicateParameterGuard, :read_body, []}
      )

    conn =
      Plug.Test.conn(:post, "/oauth/token", body)
      |> put_req_header("content-type", "multipart/form-data; boundary=request-boundary")
      |> Plug.Parsers.call(parser)
      |> put_private(:attesto_phoenix_config, controller_config())

    assert conn.body_params == %{"client_id" => "second"}
    refute Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_analysis)
    error = assert_raise WrapperError, fn -> ProbeController.call(conn, :show) end

    assert %Plug.BadRequestError{
             message:
               "request body validation is unavailable; install AttestoPhoenix.DuplicateParameterGuard.read_body/2 as the endpoint body reader"
           } = error.reason

    assert_receive {:missing_analysis, %{count: 1}, %{format: :multipart, method: "POST"}}
  end

  test "reading multipart directly does not claim duplicate analysis or retain its bytes" do
    conn =
      Plug.Test.conn(:post, "/oauth/token", "unparsed-body")
      |> put_req_header("content-type", "multipart/form-data; boundary=request-boundary")

    assert {:ok, "unparsed-body", conn} = DuplicateParameterGuard.read_body(conn, [])
    assert DuplicateParameterGuard.body_analysis_missing?(conn)
    refute Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_analysis)
    refute Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_chunks)
  end

  test "duplicate rejection precedes missing-reader configuration enforcement" do
    conn =
      Plug.Test.conn(:post, "/oauth/token?client_id=first&client_id=second", "grant_type=client_credentials")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form({Plug.Conn, :read_body, []})
      |> put_private(:attesto_phoenix_config, controller_config())

    error = assert_raise WrapperError, fn -> ProbeController.call(conn, :show) end
    assert %Plug.BadRequestError{message: "request contains an ambiguous parameter"} = error.reason
  end

  test "controller dispatch rejects duplicate query parameters before map collapse" do
    conn =
      Plug.Test.conn(
        :get,
        "/oauth/authorize?client_id=first&client%5Fid=second&response_type=code"
      )
      |> fetch_query_params()

    error = assert_raise WrapperError, fn -> ProbeController.call(conn, :show) end
    assert %Plug.BadRequestError{message: "request contains an ambiguous parameter"} = error.reason
  end

  test "configured body reader rejects duplicate form parameters before map conversion" do
    conn =
      Plug.Test.conn(
        :post,
        "/oauth/token",
        "grant_type=authorization_code&code=first&co%64e=second"
      )
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form()

    # Endpoint parsing still succeeds so the body reader does not alter other
    # host routes. Attesto controller dispatch consumes and enforces the marker.
    assert {:error, {:duplicate_parameter, "code"}, cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)

    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
  end

  test "rejects ambiguity across query and body parameter sources" do
    conn =
      Plug.Test.conn(:post, "/oauth/token?client_id=query-client", "client_id=body-client")
      |> put_req_header("content-type", "application/x-www-form-urlencoded; charset=utf-8")
      |> parse_form()

    assert {:error, {:duplicate_parameter, "client_id"}, _cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)
  end

  test "configured body reader rejects duplicate JSON object names" do
    conn =
      Plug.Test.conn(
        :post,
        "/oauth/register",
        ~s({"redirect_uris":["https://client.example/cb"],"metadata":{"name":"first","name":"second"}})
      )
      |> put_req_header("content-type", "application/json")

    parsed = parse_json(conn)

    assert {:error, {:duplicate_parameter, "name"}, _cleaned} =
             DuplicateParameterGuard.validate_and_forget(parsed)
  end

  test "detects duplicate form names split across body-reader chunks" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["code=first&", "co%64e=second"])

    assert {:more, "code=first&", conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    assert {:ok, "co%64e=second", conn} = DuplicateParameterGuard.read_body(conn, [], reader)

    assert {:error, {:duplicate_parameter, "code"}, cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)

    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
  end

  test "detects duplicate JSON names split across body-reader chunks" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/register", "")
      |> put_req_header("content-type", "application/json")
      |> ChunkedReader.put_chunks([~s({"metadata":{"name":"first",), ~s("name":"second"}})])

    assert {:more, ~s({"metadata":{"name":"first",), conn} =
             DuplicateParameterGuard.read_body(conn, [], reader)

    assert {:ok, ~s("name":"second"}}), conn} =
             DuplicateParameterGuard.read_body(conn, [], reader)

    assert {:error, {:duplicate_parameter, "name"}, cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)

    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
  end

  test "clean JSON completed across reads discards raw chunks and records analysis" do
    capture_missing_analysis()
    reader = {ChunkedReader, :read_body, []}
    body = ~s({"client_name":"example"})

    conn =
      Plug.Test.conn(:post, "/oauth/register", "")
      |> put_req_header("content-type", "application/json")
      |> ChunkedReader.put_chunks([~s({"client_name":), ~s("example"})])

    assert {:more, ~s({"client_name":), conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    assert Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_chunks)
    assert {:ok, ~s("example"}), conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    conn = %{conn | body_params: JSON.decode!(body)}

    refute DuplicateParameterGuard.body_analysis_missing?(conn)
    refute Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_chunks)
    assert {:ok, cleaned} = DuplicateParameterGuard.validate_and_forget(conn)
    assert cleaned.body_params == %{"client_name" => "example"}
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
    refute_received {:missing_analysis, _, _}
  end

  test "preserves :more so Plug.Parsers enforces its request length" do
    reader = {DuplicateParameterGuard, :read_body, [{ChunkedReader, :read_body, []}]}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["code=first&", "code=second"])

    assert_raise RequestTooLargeError, fn -> parse_form(conn, reader) end
  end

  test "keeps the first completed form analysis if the body is read again" do
    body = "client_id=first&client_id=second"

    conn =
      Plug.Test.conn(:post, "/oauth/token", body)
      |> put_req_header("content-type", "application/x-www-form-urlencoded")

    assert {:ok, ^body, conn} = DuplicateParameterGuard.read_body(conn, [])
    assert {:ok, "", conn} = DuplicateParameterGuard.read_body(conn, [])

    assert {:error, {:duplicate_parameter, "client_id"}, _cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)
  end

  test "forgets incomplete raw chunks before controller dispatch" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["code=first&", "code=second"])

    assert {:more, "code=first&", conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    assert Map.has_key?(conn.private, :attesto_phoenix_duplicate_parameter_chunks)

    assert {:ok, cleaned} = DuplicateParameterGuard.validate_and_forget(conn)
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
  end

  test "bounds retained chunks by the configured body length" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["client_id=", "first"])

    assert {:more, "client_id=", conn} =
             DuplicateParameterGuard.read_body(conn, [length: 10], reader)

    assert {:ok, "first", conn} =
             DuplicateParameterGuard.read_body(conn, [length: 10], reader)

    assert {:error, :body_too_large, cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)

    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_chunks)
  end

  test "uses the initial content type for a body completed across reads" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["code=first&", "code=second"])

    assert {:more, "code=first&", conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    conn = delete_req_header(conn, "content-type")
    assert {:ok, "code=second", conn} = DuplicateParameterGuard.read_body(conn, [], reader)

    assert {:error, {:duplicate_parameter, "code"}, _cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)
  end

  test "treats nested-name syntax as the same top-level scalar parameter" do
    conn =
      Plug.Test.conn(:get, "/oauth/authorize?state=first&state%5B%5D=second")
      |> fetch_query_params()

    assert {:error, {:duplicate_parameter, "state"}, _cleaned} =
             DuplicateParameterGuard.validate_and_forget(conn)
  end

  test "single bracketed query and form names are refused on PAR and token dispatch" do
    for {controller, action, path} <- [
          {PARController, :create, "/oauth/par"},
          {TokenController, :token, "/oauth/token"}
        ],
        name <- ["state[]", "prompt[value]", "resource[]", "extension[", "scope%5B%5D"],
        source <- [:query, :body] do
      conn =
        if source == :query do
          Plug.Test.conn(:post, path <> "?" <> name <> "=x") |> fetch_query_params()
        else
          Plug.Test.conn(:post, path, name <> "=x")
          |> put_req_header("content-type", "application/x-www-form-urlencoded")
          |> parse_form()
        end

      assert {:error, :bracketed_parameter, cleaned} = DuplicateParameterGuard.validate_and_forget(conn)
      refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
      error = assert_raise WrapperError, fn -> controller.call(conn, action) end
      assert %Plug.BadRequestError{} = error.reason
      assert Plug.Exception.status(error.reason) == 400
    end
  end

  test "JSON member names containing brackets remain literal names" do
    conn =
      Plug.Test.conn(:post, "/oauth/token", ~s({"extension[]":"x"}))
      |> put_req_header("content-type", "application/json")
      |> parse_json()

    assert {:ok, guarded} = DuplicateParameterGuard.validate_and_forget(conn)
    assert guarded.params == %{"extension[]" => "x"}
  end

  test "a bracketed form name split across chunks is refused" do
    reader = {ChunkedReader, :read_body, []}

    conn =
      Plug.Test.conn(:post, "/oauth/token", "")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> ChunkedReader.put_chunks(["resource%5", "B%5D=x"])

    assert {:more, _, conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    assert {:ok, _, conn} = DuplicateParameterGuard.read_body(conn, [], reader)
    assert {:error, :bracketed_parameter, _} = DuplicateParameterGuard.validate_and_forget(conn)
  end

  test "preserves RFC 8707 repeated resource indicators instead of collapsing them" do
    a = "https://a.example/api"
    b = "https://b.example/api"

    body =
      URI.encode_query([
        {"grant_type", "client_credentials"},
        {"resource", a},
        {"resource", b}
      ])

    conn =
      Plug.Test.conn(:post, "/oauth/token", body)
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form()

    assert {:ok, guarded} = DuplicateParameterGuard.validate_and_forget(conn)
    assert guarded.body_params["resource"] == [a, b]
    assert guarded.params["resource"] == [a, b]
    refute Map.has_key?(guarded.private, :attesto_phoenix_duplicate_parameter_analysis)
  end

  test "collects repeated JSON names across nested objects and arrays" do
    conn =
      Plug.Test.conn(
        :post,
        "/oauth/register",
        ~s({"client_id":"a","client_id":"b","nested":[{"scope":"x","scope":"y"}],"state":"x","state":"y"})
      )
      |> put_req_header("content-type", "application/json")
      |> parse_json()

    assert {:error, {:duplicate_parameter, _}, cleaned} = DuplicateParameterGuard.validate_and_forget(conn)
    assert cleaned.private.attesto_phoenix_repeated_parameters == ["client_id", "scope", "state"]
    refute Map.has_key?(cleaned.private, :attesto_phoenix_duplicate_parameter_analysis)
  end

  test "keeps distinct scalar parameters unchanged" do
    conn =
      Plug.Test.conn(:post, "/oauth/token?trace=one", "grant_type=client_credentials&scope=read")
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> parse_form()

    assert {:ok, guarded} = DuplicateParameterGuard.validate_and_forget(conn)
    assert guarded.params["grant_type"] == "client_credentials"
    assert guarded.params["scope"] == "read"
    assert guarded.params["trace"] == "one"
  end
end
