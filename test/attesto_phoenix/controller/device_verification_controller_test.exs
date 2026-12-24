defmodule AttestoPhoenix.Controller.DeviceVerificationControllerTest do
  @moduledoc false
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.DeviceCode
  alias Attesto.DeviceCodeStore.ETS
  alias Attesto.DeviceCodeStore.ETS, as: Store
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.DeviceVerificationController, as: Controller
  alias Plug.Conn.WrapperError

  @config_key AttestoPhoenix.Config

  defmodule FaultStore do
    @moduledoc false
    @behaviour Attesto.DeviceCodeStore

    def return_next(operation, value) do
      Process.put({__MODULE__, operation}, {:return, value})
      :ok
    end

    def reset do
      for operation <- [:lookup, :approve, :deny], do: Process.delete({__MODULE__, operation})
      :ok
    end

    @impl true
    def put(entry), do: ETS.put(entry)

    @impl true
    def lookup_user_code(user_code), do: next(:lookup, fn -> ETS.lookup_user_code(user_code) end)

    @impl true
    def get(device_code_hash), do: ETS.get(device_code_hash)

    @impl true
    def approve(user_code, approval, opts) do
      send(self(), {__MODULE__, :approve_called})
      next(:approve, fn -> ETS.approve(user_code, approval, opts) end)
    end

    @impl true
    def deny(user_code, opts), do: next(:deny, fn -> ETS.deny(user_code, opts) end)

    @impl true
    def poll(device_code_hash, opts), do: ETS.poll(device_code_hash, opts)

    @impl true
    def consume(device_code_hash, opts), do: ETS.consume(device_code_hash, opts)

    defp next(operation, fallback) do
      case Process.delete({__MODULE__, operation}) do
        {:return, value} -> value
        nil -> fallback.()
      end
    end
  end

  setup do
    start_supervised!(Store)
    Store.reset()
    FaultStore.reset()

    prev_otp = Application.get_env(:attesto_phoenix, :otp_app)
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    base = [
      issuer: "https://issuer.example",
      audience: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      repo: __MODULE__.Repo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _c, _g -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      device_code_store: Store,
      device_authorization: [enabled: true],
      require_https: false,
      # Host login: a fixed signed-in user.
      authenticate_device_user: fn _conn -> {:ok, %{subject: "user-1", claims: %{"acr" => "phr"}}} end,
      # Host renderer: echo the stage as JSON so the test can assert on it.
      render_device_verification: fn conn, view ->
        conn |> put_status(200) |> Phoenix.Controller.json(%{stage: view.stage, user_code: view.user_code})
      end
    ]

    Application.put_env(:attesto_phoenix, @config_key, base)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, @config_key)

      if prev_otp,
        do: Application.put_env(:attesto_phoenix, :otp_app, prev_otp),
        else: Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    {:ok, %{device_code: dc, user_code: uc}} = DeviceCode.issue(Store, %{client_id: "cli-1", scope: ["read"]})
    {:ok, device_code: dc, user_code: uc}
  end

  defmodule Keystore do
    @moduledoc false
  end

  defmodule Repo do
    @moduledoc false
  end

  defp call(method, params, headers \\ [{"origin", "https://issuer.example"}]) do
    method
    |> conn("/oauth/device_verification", params)
    |> then(&Enum.reduce(headers, &1, fn {name, value}, conn -> put_req_header(conn, name, value) end))
    |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, @config_key)))
    |> Controller.verify(params)
  end

  defp body(conn), do: JSON.decode!(conn.resp_body)

  defp use_store(store) do
    config = Application.fetch_env!(:attesto_phoenix, @config_key)
    Application.put_env(:attesto_phoenix, @config_key, Keyword.put(config, :device_code_store, store))
  end

  defp set_user_code_length(length) do
    config = Application.fetch_env!(:attesto_phoenix, @config_key)
    device_opts = config |> Keyword.fetch!(:device_authorization) |> Keyword.put(:user_code_length, length)
    Application.put_env(:attesto_phoenix, @config_key, Keyword.put(config, :device_authorization, device_opts))
  end

  defp put_config(overrides) do
    config = Application.fetch_env!(:attesto_phoenix, @config_key)
    Application.put_env(:attesto_phoenix, @config_key, Keyword.merge(config, overrides))
  end

  defp set_authenticated_subject(subject) do
    config = Application.fetch_env!(:attesto_phoenix, @config_key)

    Application.put_env(
      :attesto_phoenix,
      @config_key,
      Keyword.put(config, :authenticate_device_user, fn _conn -> {:ok, subject} end)
    )
  end

  defp dispatch(method, suffix, body) do
    config =
      Application.fetch_env!(:attesto_phoenix, @config_key)
      |> Keyword.put(:on_event, fn event -> send(self(), {:event, event.name}) end)
      |> Keyword.put(:authenticate_device_user, fn _conn ->
        send(self(), :device_authenticated)
        {:ok, %{subject: "user-1", claims: %{}}}
      end)
      |> Config.new()

    conn(method, "/oauth/device_verification" <> suffix, body)
    |> put_req_header("content-type", "application/x-www-form-urlencoded")
    |> put_req_header("origin", "https://issuer.example")
    |> Plug.Parsers.call(
      Plug.Parsers.init(
        parsers: [:urlencoded],
        body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
      )
    )
    |> put_private(:attesto_phoenix_config, config)
    |> Controller.call(:verify)
  end

  for source <- [:query_only, :query_and_body] do
    test "POST refuses #{source} before authentication or approval", %{user_code: uc} do
      body = if unquote(source) == :query_and_body, do: "decision=approve", else: ""

      query =
        URI.encode_query(if body == "", do: %{"user_code" => uc, "decision" => "approve"}, else: %{"user_code" => uc})

      error = assert_raise WrapperError, fn -> dispatch(:post, "?" <> query, body) end
      assert %Plug.BadRequestError{} = error.reason
      assert Plug.Exception.status(error.reason) == 400
      assert {:ok, %{status: :pending}} = DeviceCode.lookup(Store, uc)
      refute_received :device_authenticated
      refute_received {:event, :authorization_failed}
    end
  end

  for suffix <- ["", "?"] do
    test "POST approves a guarded body with URL suffix #{inspect(suffix)}", %{user_code: uc} do
      result = dispatch(:post, unquote(suffix), URI.encode_query(%{"user_code" => uc, "decision" => "approve"}))
      assert result.query_string == ""
      assert body(result)["stage"] == "approved"
      assert {:ok, %{status: :approved}} = DeviceCode.lookup(Store, uc)
      assert_received :device_authenticated
      refute_received {:event, :authorization_failed}
    end
  end

  test "a decision from another origin is refused before the login callback", %{user_code: uc} do
    test_pid = self()

    put_config(
      authenticate_device_user: fn _conn ->
        send(test_pid, :device_authenticated)
        {:ok, %{subject: "user-1"}}
      end
    )

    for headers <- [
          [],
          [{"origin", "null"}],
          [{"origin", "https://attacker.example"}],
          [{"origin", "https://issuer.example"}, {"sec-fetch-site", "cross-site"}]
        ],
        decision <- ["approve", "deny"] do
      conn = call(:post, %{"user_code" => uc, "decision" => decision}, headers)
      assert conn.status == 403
      assert body(conn)["error"] == "invalid_request"
    end

    refute_received :device_authenticated
    assert {:ok, %{status: :pending}} = DeviceCode.lookup(Store, uc)
    assert call(:get, %{"user_code" => uc}, []).status == 200
  end

  test "GET with a user_code shows the confirm prompt (no approval)", %{user_code: uc, device_code: dc} do
    conn = call(:get, %{"user_code" => uc})
    assert conn.status == 200
    assert body(conn)["stage"] == "prompt"

    # No auto-approval: the code is still pending.
    assert {:error, :authorization_pending} = DeviceCode.redeem(Store, dc, %{client_id: "cli-1"}, interval: 0)
  end

  test "POST decision=approve approves the code", %{user_code: uc, device_code: dc} do
    conn = call(:post, %{"user_code" => uc, "decision" => "approve"})
    assert body(conn)["stage"] == "approved"

    assert {:ok, grant} = DeviceCode.redeem(Store, dc, %{client_id: "cli-1"}, interval: 0)
    assert grant.subject == "user-1"
    assert grant.scope == ["read"]
    assert grant.claims == %{"acr" => "phr"}
  end

  test "approval rejects a host scope that exceeds the pending device request", %{
    user_code: user_code,
    device_code: device_code
  } do
    set_authenticated_subject(%{subject: "user-1", scope: ["read", "admin"], claims: %{}})

    conn = call(:post, %{"user_code" => user_code, "decision" => "approve"})

    assert body(conn)["stage"] == "invalid"

    assert {:error, :authorization_pending} =
             DeviceCode.redeem(Store, device_code, %{client_id: "cli-1"}, interval: 0)
  end

  describe "with :authorize_subject_scope" do
    setup do
      parent = self()

      put_config(
        load_client: fn
          "cli-1" -> {:ok, %{id: "cli-1"}}
          _ -> {:error, :not_found}
        end,
        authorize_subject_scope: fn client, subject, scope, resources ->
          send(parent, {:ceiling, client, subject, scope, resources})

          if "https://admin.example" in resources,
            do: {:error, :invalid_target},
            else: {:ok, scope -- ["admin"]}
        end,
        render_device_verification: fn conn, view ->
          scope = view.pending && view.pending.scope
          Phoenix.Controller.json(conn, %{stage: view.stage, scope: scope})
        end
      )
    end

    defp issue_device(attrs) do
      {:ok, issued} = DeviceCode.issue(Store, Map.merge(%{client_id: "cli-1", scope: ["read", "admin"]}, attrs))
      issued
    end

    test "the prompt shows, and approval grants, only what the user may grant" do
      issued = issue_device(%{resource: ["https://api.example"]})

      assert %{"stage" => "prompt", "scope" => ["read"]} = body(call(:get, %{"user_code" => issued.user_code}))

      assert_received {:ceiling, %{id: "cli-1"}, %{subject: "user-1"}, ["read", "admin"], ["https://api.example"]}

      assert %{"stage" => "approved"} =
               body(call(:post, %{"user_code" => issued.user_code, "decision" => "approve"}))

      assert {:ok, %{scope: ["read"]}} =
               DeviceCode.redeem(Store, issued.device_code, %{client_id: "cli-1"}, interval: 0)
    end

    test "a scope the host's subject map supplies cannot exceed the ceiling" do
      set_authenticated_subject(%{subject: "user-1", scope: ["admin"]})
      issued = issue_device(%{})

      assert %{"stage" => "approved"} =
               body(call(:post, %{"user_code" => issued.user_code, "decision" => "approve"}))

      assert {:ok, %{scope: []}} =
               DeviceCode.redeem(Store, issued.device_code, %{client_id: "cli-1"}, interval: 0)
    end

    test "a refused resource or an unknown client is neither shown nor approved" do
      for attrs <- [%{resource: ["https://admin.example"]}, %{client_id: "gone"}] do
        issued = issue_device(attrs)

        assert %{"stage" => "invalid"} = body(call(:get, %{"user_code" => issued.user_code}))

        assert %{"stage" => "invalid"} =
                 body(call(:post, %{"user_code" => issued.user_code, "decision" => "approve"}))

        client_id = Map.get(attrs, :client_id, "cli-1")

        assert {:error, :authorization_pending} =
                 DeviceCode.redeem(Store, issued.device_code, %{client_id: client_id}, interval: 0)
      end
    end
  end

  test "approval accepts a space-delimited narrowed host scope" do
    set_authenticated_subject(%{subject: "user-1", scope: "read", claims: %{}})

    {:ok, %{device_code: device_code, user_code: user_code}} =
      DeviceCode.issue(Store, %{client_id: "cli-1", scope: ["read", "write"]})

    assert body(call(:post, %{"user_code" => user_code, "decision" => "approve"}))["stage"] == "approved"

    assert {:ok, %{scope: ["read"]}} =
             DeviceCode.redeem(Store, device_code, %{client_id: "cli-1"}, interval: 0)
  end

  test "a lookup integration failure cannot reach the approval transition", %{
    user_code: uc,
    device_code: dc
  } do
    use_store(FaultStore)
    FaultStore.return_next(:lookup, {:error, :store_unavailable})

    error =
      assert_raise RuntimeError, fn ->
        call(:post, %{"user_code" => uc, "decision" => "approve"})
      end

    assert Exception.message(error) ==
             "Attesto.DeviceCode.lookup/2 violated its return contract"

    refute Exception.message(error) =~ "store_unavailable"
    refute_received {FaultStore, :approve_called}
    assert {:ok, %{status: :pending, scope: ["read"]}} = DeviceCode.lookup(Store, uc)

    assert {:error, :authorization_pending} =
             DeviceCode.redeem(Store, dc, %{client_id: "cli-1"}, interval: 0)
  end

  test "malformed lookup, approval, and denial returns fail loudly without values", %{user_code: uc} do
    use_store(FaultStore)

    FaultStore.return_next(:lookup, {:ok, %{status: :pending, scope: :malformed_lookup_secret}})

    lookup_error =
      assert_raise RuntimeError, fn ->
        call(:get, %{"user_code" => uc})
      end

    assert Exception.message(lookup_error) ==
             "Attesto.DeviceCode.lookup/2 violated its return contract"

    refute Exception.message(lookup_error) =~ "malformed_lookup_secret"

    FaultStore.return_next(:approve, :malformed_approval_secret)

    approval_error =
      assert_raise RuntimeError, fn ->
        call(:post, %{"user_code" => uc, "decision" => "approve"})
      end

    assert Exception.message(approval_error) ==
             "Attesto.DeviceCode.approve/3 violated its return contract"

    refute Exception.message(approval_error) =~ "malformed_approval_secret"

    FaultStore.return_next(:deny, :malformed_denial_secret)

    denial_error =
      assert_raise RuntimeError, fn ->
        call(:post, %{"user_code" => uc, "decision" => "deny"})
      end

    assert Exception.message(denial_error) ==
             "Attesto.DeviceCode.deny/2 violated its return contract"

    refute Exception.message(denial_error) =~ "malformed_denial_secret"
  end

  test "documented approval and denial outcomes remain ordinary invalid-code UI", %{user_code: uc} do
    use_store(FaultStore)

    FaultStore.return_next(:approve, {:error, :expired})
    assert body(call(:post, %{"user_code" => uc, "decision" => "approve"}))["stage"] == "invalid"

    FaultStore.return_next(:deny, {:error, :already_decided})
    assert body(call(:post, %{"user_code" => uc, "decision" => "deny"}))["stage"] == "invalid"
  end

  test "POST decision=deny denies the code", %{user_code: uc, device_code: dc} do
    conn = call(:post, %{"user_code" => uc, "decision" => "deny"})
    assert body(conn)["stage"] == "denied"
    assert {:error, :access_denied} = DeviceCode.redeem(Store, dc, %{client_id: "cli-1"}, interval: 0)
  end

  test "configured twelve-character codes can be looked up and approved" do
    set_user_code_length(12)

    assert {:ok, %{device_code: device_code, user_code: user_code}} =
             DeviceCode.issue(Store, %{client_id: "cli-1", scope: ["read"]}, user_code_length: 12)

    assert String.length(String.replace(user_code, "-", "")) == 12
    assert body(call(:get, %{"user_code" => user_code}))["stage"] == "prompt"
    assert body(call(:post, %{"user_code" => user_code, "decision" => "approve"}))["stage"] == "approved"

    assert {:ok, %{subject: "user-1"}} =
             DeviceCode.redeem(Store, device_code, %{client_id: "cli-1"}, interval: 0)
  end

  test "configured twelve-character codes can be denied" do
    set_user_code_length(12)

    assert {:ok, %{user_code: user_code}} =
             DeviceCode.issue(Store, %{client_id: "cli-1", scope: ["read"]}, user_code_length: 12)

    assert body(call(:post, %{"user_code" => user_code, "decision" => "deny"}))["stage"] == "denied"
  end

  test "GET with an expired user_code renders :invalid instead of the prompt" do
    issued_at = System.system_time(:second) - 120

    assert {:ok, %{user_code: user_code}} =
             DeviceCode.issue(Store, %{client_id: "cli-1", scope: ["read"]}, now: issued_at, ttl: 60)

    assert body(call(:get, %{"user_code" => user_code}))["stage"] == "invalid"
    assert body(call(:post, %{"user_code" => user_code, "decision" => "approve"}))["stage"] == "invalid"
  end

  test "an unknown / malformed user_code renders :invalid" do
    assert body(call(:post, %{"user_code" => "BCDFGHJK", "decision" => "approve"}))["stage"] == "invalid"
    assert body(call(:get, %{"user_code" => "not-a-code"}))["stage"] == "invalid"
  end

  test "a halt from the login callback takes over the connection" do
    Application.put_env(
      :attesto_phoenix,
      @config_key,
      Keyword.put(Application.get_env(:attesto_phoenix, @config_key), :authenticate_device_user, fn conn ->
        {:halt, Plug.Conn.send_resp(conn, 302, "login")}
      end)
    )

    conn = call(:get, %{"user_code" => "BCDF-GHJK"})
    assert conn.status == 302
  end
end
