defmodule AttestoPhoenix.AuthorizationServer.DeviceAuthorizationTest do
  @moduledoc false
  # Core device-authorization request processing (RFC 8628 §3.2) over the
  # in-memory Attesto.DeviceCodeStore.ETS reference store.
  use ExUnit.Case, async: false

  alias Attesto.DeviceCode
  alias Attesto.DeviceCodeStore.ETS, as: Store
  alias AttestoPhoenix.AuthorizationServer.DeviceAuthorization
  alias AttestoPhoenix.AuthorizationServer.DeviceAuthorization.Request
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.OAuthError

  defmodule StubKeystore do
    @moduledoc false
  end

  defmodule StubRepo do
    @moduledoc false
  end

  setup do
    start_supervised!(Store)
    Store.reset()
    :ok
  end

  defp config(overrides \\ []) do
    [
      issuer: "https://issuer.example",
      audience: "https://api.example.com",
      keystore: StubKeystore,
      repo: StubRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _client, _given -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_id: fn client -> Map.get(client, :id) end,
      scopes_supported: ["read", "write"],
      device_code_store: Store,
      device_authorization: [enabled: true, code_ttl_seconds: 600, poll_interval_seconds: 5]
    ]
    |> Keyword.merge(overrides)
    |> Config.new()
  end

  defp request(client, params, overrides \\ []) do
    struct!(
      %Request{client: client, client_auth_method: :client_secret_basic, params: params, dpop_input: %{}},
      overrides
    )
  end

  test "issues a device code + user code and the RFC 8628 §3.2 body" do
    config = config()
    client = %{id: "cli-1"}

    assert {:ok, response} = DeviceAuthorization.request(config, request(client, %{"scope" => "read"}))

    assert is_binary(response.device_code)
    assert response.user_code =~ ~r/^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/
    assert response.verification_uri == "https://issuer.example/oauth/device_verification"
    assert response.verification_uri_complete == response.verification_uri <> "?user_code=" <> response.user_code
    assert response.expires_in == 600
    assert response.interval == 5

    # The code is bound and pollable: pending until approved.
    assert {:error, :authorization_pending} =
             DeviceCode.redeem(Store, response.device_code, %{client_id: "cli-1"}, interval: 0)
  end

  test "verification_uri_complete preserves an existing verification URI query" do
    config =
      config(
        device_authorization: [
          enabled: true,
          code_ttl_seconds: 600,
          poll_interval_seconds: 5,
          verification_uri: "https://verify.example/device?flow=login&flow=reauth"
        ]
      )

    assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{}))

    assert URI.parse(response.verification_uri_complete).query ==
             "flow=login&flow=reauth&user_code=#{response.user_code}"
  end

  test "a configured client_id callback cannot fall through to the presented identifier" do
    config = config(client_id: fn _client -> nil end)
    request = request(%{id: "cli-1"}, %{"scope" => "read"}, request_client_id: "cli-1")

    error =
      assert_raise RuntimeError, fn ->
        DeviceAuthorization.request(config, request)
      end

    assert Exception.message(error) ==
             "AttestoPhoenix.Config :client_id callback violated its return contract"

    assert :ets.info(Store, :size) == 0
  end

  test "binds the requested scope (visible on the verification view)" do
    config = config()
    assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read write"}))
    assert {:ok, view} = DeviceCode.lookup(Store, response.user_code)
    assert view.scope == ["read", "write"]
  end

  test "rejects an unserved RFC 8707 resource with invalid_target" do
    config = config()
    params = %{"scope" => "read", "resource" => "https://evil.example/api"}

    assert {:error, %OAuthError{error: :invalid_target}} =
             DeviceAuthorization.request(config, request(%{id: "cli-1"}, params))
  end

  test "binds an allow-listed resource" do
    config = config(resource_indicators: [allowed_resources: ["https://api.example.com/a"]])
    params = %{"resource" => "https://api.example.com/a"}
    assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, params))
    assert {:ok, view} = DeviceCode.lookup(Store, response.user_code)
    assert view.resource == ["https://api.example.com/a"]
  end

  test "resource callbacks receive CIMD metadata rather than the internal wrapper" do
    resource = "https://api.example.com/cimd"
    client_id = "https://client.example/metadata.json"
    client = %CIMDClient{metadata: %{"client_id" => client_id, "resources" => [resource]}}

    config =
      config(
        resource_indicators: [
          allowed_resources_for: fn metadata ->
            assert is_map(metadata)
            refute match?(%CIMDClient{}, metadata)
            Map.fetch!(metadata, "resources")
          end
        ]
      )

    req = %Request{
      client: client,
      client_auth_method: :private_key_jwt,
      request_client_id: client_id,
      params: %{"resource" => resource},
      dpop_input: %{}
    }

    assert {:ok, response} = DeviceAuthorization.request(config, req)
    assert {:ok, %{resource: [^resource]}} = DeviceCode.lookup(Store, response.user_code)
  end

  describe "default resource for a request naming none (resource_indicators :default_resources_for)" do
    @default_resource "https://api.example.com/mcp/reports"

    defp default_resource_config(default_fun, extra \\ []) do
      test_pid = self()

      config(
        Keyword.merge(
          [
            authorize_scope: fn _client, requested ->
              send(test_pid, {:scope_policy, requested})
              {:ok, if(requested == [], do: ["reports"], else: requested)}
            end,
            resource_indicators: [allowed_resources: [@default_resource], default_resources_for: default_fun]
          ],
          extra
        )
      )
    end

    test "binds the default resource and authorized scope from the scope policy" do
      test_pid = self()

      config =
        default_resource_config(fn client, scope ->
          send(test_pid, {:default_resources_for, client, scope})
          [@default_resource]
        end)

      assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{}))
      assert {:ok, view} = DeviceCode.lookup(Store, response.user_code)

      assert view.resource == [@default_resource]
      assert view.scope == ["reports"]
      assert_received {:scope_policy, []}
      assert_received {:default_resources_for, %{id: "cli-1"}, ["reports"]}
    end

    test "a default the client may not target is invalid_target and nothing is issued" do
      config = default_resource_config(fn _client, _scope -> ["https://evil.example/api"] end)

      assert {:error, %OAuthError{error: :invalid_target}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))

      assert :ets.info(Store, :size) == 0
    end

    test "a malformed default is invalid_target and nothing is issued" do
      config = default_resource_config(fn _client, _scope -> ["not a uri"] end)

      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, %OAuthError{error: :invalid_target}} =
                 DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      end)

      assert :ets.info(Store, :size) == 0
    end

    test "a callback that breaks its return contract raises" do
      config = default_resource_config(fn _client, _scope -> :reports end)

      assert_raise RuntimeError, ~r/violated its return contract/, fn ->
        DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      end
    end

    test "an explicit resource wins and the default-resource callback does not run here" do
      test_pid = self()

      config =
        default_resource_config(fn _client, _scope ->
          send(test_pid, :default_resources_for)
          ["https://evil.example/api"]
        end)

      params = %{"scope" => "read", "resource" => @default_resource}
      assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, params))
      assert {:ok, %{resource: [@default_resource]}} = DeviceCode.lookup(Store, response.user_code)
      refute_received :default_resources_for
      assert_received {:scope_policy, ["read"]}
    end

    test "a scope refusal while choosing the default is invalid_scope" do
      config =
        default_resource_config(fn _client, _scope -> [@default_resource] end,
          authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end
        )

      assert {:error, %OAuthError{error: :invalid_scope}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))

      assert :ets.info(Store, :size) == 0
    end

    test "without the callback the scope policy still runs and no resource is bound" do
      test_pid = self()

      config =
        config(
          authorize_scope: fn _client, requested ->
            send(test_pid, {:scope_policy, requested})
            {:ok, requested}
          end
        )

      assert {:ok, response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      assert {:ok, %{resource: []}} = DeviceCode.lookup(Store, response.user_code)
      assert_received {:scope_policy, ["read"]}
    end
  end

  test "a public client without a DPoP proof is rejected (security)" do
    config = config()
    req = request(%{id: "cli-pub"}, %{"scope" => "read"}, client_auth_method: :none)
    assert {:error, %OAuthError{error: :invalid_client}} = DeviceAuthorization.request(config, req)
  end

  test "fails server_error when no device_code_store is configured" do
    config = config(device_code_store: nil)

    assert {:error, %OAuthError{error: :server_error}} =
             DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{}))
  end

  test "device_code is in grant_types_supported when enabled" do
    assert "urn:ietf:params:oauth:grant-type:device_code" in Config.grant_types_supported(config())

    refute "urn:ietf:params:oauth:grant-type:device_code" in Config.grant_types_supported(
             config(device_authorization: [enabled: false])
           )
  end

  describe "scope catalog and size bounds" do
    test "refuses scopes not in scopes_supported when no custom authorize_scope is configured" do
      config = config(scopes_supported: ["read"])

      assert {:error, %OAuthError{error: :invalid_scope, status: 400}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read write"}))

      assert :ets.info(Store, :size) == 0

      assert {:ok, _response} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
    end

    test "with default empty scopes_supported and no authorize_scope, refuses uncatalogued scopes" do
      config = config(scopes_supported: [])

      assert {:error, %OAuthError{error: :invalid_scope, status: 400}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))

      assert :ets.info(Store, :size) == 0

      assert {:ok, _response} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "openid"}))
    end

    test "refuses a scope parameter exceeding the byte length cap before storing anything" do
      long_token = String.duplicate("a", 8_193)
      config = config(authorize_scope: fn _client, requested -> {:ok, requested} end)

      assert {:error, %OAuthError{error: :invalid_scope, status: 400}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => long_token}))

      assert :ets.info(Store, :size) == 0
    end

    test "refuses a scope parameter exceeding the token count cap before storing anything" do
      too_many = Enum.map_join(1..65, " ", &"s#{&1}")
      config = config(authorize_scope: fn _client, requested -> {:ok, requested} end)

      assert {:error, %OAuthError{error: :invalid_scope, status: 400}} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => too_many}))

      assert :ets.info(Store, :size) == 0

      at_limit = Enum.map_join(1..64, " ", &"s#{&1}")

      assert {:ok, response} =
               DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => at_limit}))

      assert {:ok, view} = DeviceCode.lookup(Store, response.user_code)
      assert length(view.scope) == 64
    end
  end

  describe "live pending device grant capacity caps" do
    test "rejects invalid capacity limits in Config.new/1" do
      for key <- [:device_code_max_entries, :device_code_max_entries_per_client],
          bad <- [0, -1, "10", nil] do
        assert_raise ArgumentError, ~r/#{key} must be a positive integer/, fn ->
          config([{key, bad}])
        end
      end
    end

    test "enforces per-client live pending cap with 503 temporarily_unavailable and frees slots once decided or expired" do
      config =
        config(
          scopes_supported: ["read"],
          device_code_max_entries: 10,
          device_code_max_entries_per_client: 2
        )

      assert {:ok, first} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      assert {:ok, _second} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))

      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}} =
                 DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      end)

      # Another client is unaffected by cli-1's per-client cap.
      assert {:ok, _other} = DeviceAuthorization.request(config, request(%{id: "cli-2"}, %{"scope" => "read"}))

      # Approving a pending grant frees its pending slot for cli-1.
      assert :ok = DeviceCode.approve(Store, first.user_code, %{subject: "user-1", scope: ["read"]})
      assert {:ok, _third} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
    end

    test "enforces overall live pending cap across clients with 503 temporarily_unavailable" do
      config =
        config(
          scopes_supported: ["read"],
          device_code_max_entries: 2,
          device_code_max_entries_per_client: 2
        )

      assert {:ok, first} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
      assert {:ok, _second} = DeviceAuthorization.request(config, request(%{id: "cli-2"}, %{"scope" => "read"}))

      ExUnit.CaptureLog.capture_log(fn ->
        assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}} =
                 DeviceAuthorization.request(config, request(%{id: "cli-3"}, %{"scope" => "read"}))
      end)

      # Denying a pending grant frees an overall slot.
      assert :ok = DeviceCode.deny(Store, first.user_code)
      assert {:ok, _third} = DeviceAuthorization.request(config, request(%{id: "cli-3"}, %{"scope" => "read"}))
    end

    test "expired pending device grants do not count toward the live pending cap" do
      past = System.system_time(:second) - 10

      :ok =
        Store.put(%{
          device_code_hash: "expired-hash",
          user_code: "BCDFGHJK",
          data: %{client_id: "cli-1", scope: ["read"], resource: [], dpop_jkt: nil},
          status: :pending,
          subject: nil,
          expires_at: past,
          last_polled_at: nil
        })

      config =
        config(
          scopes_supported: ["read"],
          device_code_max_entries: 1,
          device_code_max_entries_per_client: 1
        )

      assert {:ok, _response} = DeviceAuthorization.request(config, request(%{id: "cli-1"}, %{"scope" => "read"}))
    end
  end
end
