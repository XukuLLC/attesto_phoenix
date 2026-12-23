defmodule AttestoPhoenix.Controller.CheckSessionControllerTest do
  @moduledoc """
  Tests for the `check_session_iframe` (OpenID Connect Session Management 1.0
  §3.3): the page is served only when the host enabled session management, and
  its script embeds the pieces the §3.2 postMessage protocol needs — the
  configured browser-state cookie name, the SHA-256 recomputation, and the
  `unchanged` / `changed` / `error` replies.
  """

  use ExUnit.Case, async: false

  import Plug.Conn, only: [put_private: 3]
  import Plug.Test

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.CheckSessionController, as: Controller

  @config_key AttestoPhoenix.Config

  defmodule StubKeystore do
    @moduledoc false
  end

  setup do
    prev_otp = Application.get_env(:attesto_phoenix, :otp_app)
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    base = [
      issuer: "https://issuer.example",
      audience: "https://issuer.example",
      keystore: StubKeystore,
      repo: __MODULE__.StubRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _c, _s -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      session_management: [enabled: true, browser_state_secret: :crypto.strong_rand_bytes(32)]
    ]

    Application.put_env(:attesto_phoenix, @config_key, base)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, @config_key)

      if prev_otp,
        do: Application.put_env(:attesto_phoenix, :otp_app, prev_otp),
        else: Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    {:ok, base: base}
  end

  defp call do
    :get
    |> conn("/oauth/check_session")
    |> put_private(:attesto_phoenix_config, Config.from_otp_app(:attesto_phoenix))
    |> Controller.show(%{})
  end

  test "serves the postMessage iframe page" do
    conn = call()

    assert conn.status == 200
    assert conn |> Plug.Conn.get_resp_header("content-type") |> List.first() =~ "text/html"

    # The §3.2 protocol pieces: the message listener, the SHA-256
    # recomputation over "client_id origin opbs salt", and the three replies.
    assert conn.resp_body =~ ~s(addEventListener("message")
    assert conn.resp_body =~ "SHA-256"
    assert conn.resp_body =~ ~s("unchanged")
    assert conn.resp_body =~ ~s("changed")
    assert conn.resp_body =~ ~s("error")
    assert conn.resp_body =~ "Promise.resolve().then"

    promise_pos = :binary.match(conn.resp_body, "Promise.resolve().then") |> elem(0)
    state_pos = :binary.match(conn.resp_body, "browserState() +") |> elem(0)
    hash_pos = :binary.match(conn.resp_body, "return sha256Hex(text)") |> elem(0)
    assert promise_pos < state_pos
    assert state_pos < hash_pos

    # The default (__Host- prefixed) browser-state cookie name is embedded.
    assert conn.resp_body =~ ~s("__Host-attesto_op_browser_state")
  end

  test "the page is cacheable (it embeds no per-user state)" do
    conn = call()
    assert conn |> Plug.Conn.get_resp_header("cache-control") |> List.first() =~ "max-age"
  end

  test "a configured cookie name is embedded instead of the default", %{base: base} do
    Application.put_env(
      :attesto_phoenix,
      @config_key,
      Keyword.put(base, :session_management,
        enabled: true,
        browser_state_cookie: "my_opbs",
        browser_state_secret: :crypto.strong_rand_bytes(32)
      )
    )

    conn = call()
    assert conn.resp_body =~ ~s("my_opbs")
    refute conn.resp_body =~ "attesto_op_browser_state"
  end

  test "404 when session management is disabled", %{base: base} do
    Application.put_env(
      :attesto_phoenix,
      @config_key,
      Keyword.put(base, :session_management, enabled: false)
    )

    conn = call()
    assert conn.status == 404
  end

  test "uses the request-private config when application config differs", %{base: base} do
    Application.put_env(
      :attesto_phoenix,
      @config_key,
      Keyword.put(base, :session_management, enabled: false)
    )

    request_config =
      base
      |> Keyword.put(:session_management,
        enabled: true,
        browser_state_cookie: "request_opbs",
        browser_state_secret: :crypto.strong_rand_bytes(32)
      )
      |> Config.new()

    response =
      :get
      |> conn("/oauth/check_session")
      |> put_private(:attesto_phoenix_config, request_config)
      |> Controller.show(%{})

    assert response.status == 200
    assert response.resp_body =~ ~s("request_opbs")
  end

  test "fails closed when request-private config is absent" do
    assert_raise ArgumentError, ~r/conn\.private\[:attesto_phoenix_config\]/, fn ->
      Controller.show(conn(:get, "/oauth/check_session"), %{})
    end
  end

  test "fails closed when request-private config is malformed" do
    conn = put_private(conn(:get, "/oauth/check_session"), :attesto_phoenix_config, :malformed)

    assert_raise ArgumentError, ~r/conn\.private\[:attesto_phoenix_config\]/, fn ->
      Controller.show(conn, %{})
    end
  end
end
