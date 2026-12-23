defmodule AttestoPhoenix.AuthorizationServer.BackchannelAuthenticationTest do
  @moduledoc """
  Conn-free tests for CIBA backchannel authentication request processing
  (OpenID Connect CIBA Core 1.0 §7), mirroring the device-authorization AS test:
  build a `%Config{}` + client, call `BackchannelAuthentication.request/2`, and
  assert the §7.3 acknowledgement (or the §13 error).
  """

  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias Attesto.CIBA
  alias Attesto.CIBAStore.ETS, as: Store
  alias AttestoPhoenix.AuthorizationServer.BackchannelAuthentication
  alias AttestoPhoenix.AuthorizationServer.BackchannelAuthentication.Request
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.OAuthError

  @issuer "https://issuer.example"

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
      issuer: @issuer,
      audience: "https://api.example.com",
      keystore: StubKeystore,
      repo: StubRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _c, _g -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_id: fn client -> Map.get(client, :id) end,
      client_jwks: fn client -> Map.get(client, :jwks) end,
      client_ciba_registration: fn client -> Map.get(client, :ciba, %{}) end,
      authenticate_ciba_user: fn _request -> {:ok, "user:alice"} end,
      ciba_store: Store,
      replay_check: fn _key, _ttl -> :ok end,
      ciba: [enabled: true]
    ]
    |> Keyword.merge(overrides)
    |> Config.new()
  end

  defp request(client, params, overrides \\ []) do
    struct!(
      %Request{
        client: client,
        client_auth_method: :private_key_jwt,
        request_client_id: Map.get(client, :id),
        params: params
      },
      overrides
    )
  end

  defp poll_client(overrides \\ %{}), do: Map.merge(%{id: "cli-1", ciba: %{token_delivery_mode: :poll}}, overrides)

  describe "request/2 happy path" do
    test "poll mode returns the §7.3 acknowledgement and creates a pending request" do
      config = config()

      assert {:ok, ack} =
               BackchannelAuthentication.request(
                 config,
                 request(poll_client(), %{
                   "scope" => "openid profile",
                   "login_hint" => "alice@example.test"
                 })
               )

      assert is_binary(ack.auth_req_id)
      assert ack.expires_in == 120
      assert ack.interval == 5

      # The bound request is redeemable (pending) at the token endpoint.
      assert {:error, :authorization_pending} =
               CIBA.redeem(Store, ack.auth_req_id, %{client_id: "cli-1"}, [])
    end

    test ":authorize_subject_scope narrows the stored request before the host is notified" do
      parent = self()

      config =
        config(
          authorize_subject_scope: fn client, subject, scope, resources ->
            send(parent, {:ceiling, client.id, subject, scope, resources})
            {:ok, scope -- ["admin"]}
          end,
          notify_ciba_user: fn _id, request, _subject ->
            send(parent, {:notified, request.scope})
            :ok
          end
        )

      params = %{"scope" => "openid admin", "login_hint" => "alice@example.test"}
      assert {:ok, ack} = BackchannelAuthentication.request(config, request(poll_client(), params))
      assert_received {:ceiling, "cli-1", %{subject: "user:alice"}, ["openid", "admin"], []}
      assert_receive {:notified, ["openid"]}
      assert {:ok, %{scope: ["openid"]}} = CIBA.lookup(Store, ack.auth_req_id)
    end

    test "an :authorize_subject_scope refusal, or a result without openid, issues nothing" do
      parent = self()

      for {result, code} <- [
            {{:error, :invalid_scope}, "invalid_scope"},
            {{:error, :invalid_target}, "invalid_target"},
            {{:ok, ["profile"]}, "invalid_scope"}
          ] do
        config =
          config(
            authorize_subject_scope: fn _client, _subject, _scope, _resources -> result end,
            notify_ciba_user: fn _id, _request, _subject -> send(parent, :notified) end
          )

        params = %{"scope" => "openid profile", "login_hint" => "alice@example.test"}
        assert {:error, error} = BackchannelAuthentication.request(config, request(poll_client(), params))
        assert to_string(error.error) == code
        refute_receive :notified, 50
      end
    end

    test "the default unsigned policy works without replay storage" do
      config = config(replay_check: nil)

      assert {:ok, %{auth_req_id: auth_req_id}} =
               BackchannelAuthentication.request(
                 config,
                 request(poll_client(), %{
                   "scope" => "openid",
                   "login_hint" => "alice@example.test"
                 })
               )

      assert is_binary(auth_req_id)
    end

    test "authorizes and persists a direct RFC 8707 resource request for the client" do
      first = "https://api.example.com/accounts"
      second = "https://api.example.com/payments"
      client = poll_client(%{resources: [first, second]})

      config =
        config(
          resource_indicators: [
            allowed_resources_for: fn registered_client -> Map.get(registered_client, :resources, []) end
          ]
        )

      params = %{
        "scope" => "openid",
        "login_hint" => "alice@example.test",
        "resource" => [first, second]
      }

      assert {:ok, ack} = BackchannelAuthentication.request(config, request(client, params))

      assert {:ok, %{data: %{resource: [^first, ^second]}}} =
               Store.lookup(Attesto.Secret.hash(ack.auth_req_id))
    end

    test "CIMD policy callbacks receive document metadata rather than the internal wrapper" do
      resource = "https://api.example.com/cimd"
      client_id = "https://client.example/metadata.json"
      client = %CIMDClient{metadata: %{"client_id" => client_id, "resources" => [resource]}}

      assert_metadata = fn metadata ->
        assert is_map(metadata)
        refute match?(%CIMDClient{}, metadata)
        metadata
      end

      config =
        config(
          client_ciba_registration: fn client_metadata ->
            assert_metadata.(client_metadata)
            %{token_delivery_mode: :poll}
          end,
          resource_indicators: [
            allowed_resources_for: fn client_metadata ->
              client_metadata |> assert_metadata.() |> Map.fetch!("resources")
            end
          ]
        )

      req = %Request{
        client: client,
        client_auth_method: :private_key_jwt,
        request_client_id: client_id,
        params: %{
          "scope" => "openid",
          "login_hint" => "alice@example.test",
          "resource" => resource
        }
      }

      assert {:ok, ack} = BackchannelAuthentication.request(config, req)

      assert {:ok, %{data: %{resource: [^resource]}}} =
               Store.lookup(Attesto.Secret.hash(ack.auth_req_id))
    end

    test "ping mode carries the client_notification_token and fires notify_ciba_user" do
      pid = self()
      client = poll_client(%{ciba: %{token_delivery_mode: :ping}})

      config =
        config(
          notify_ciba_user: fn auth_req_id, _req, subject ->
            send(pid, {:notified, auth_req_id, subject})
            :ok
          end
        )

      params = %{
        "scope" => "openid",
        "login_hint" => "alice@example.test",
        "client_notification_token" => "abcdefghijklmnopqrstuvwxyz"
      }

      assert {:ok, ack} = BackchannelAuthentication.request(config, request(client, params))
      assert ack.interval == 5

      assert_receive {:notified, auth_req_id, "user:alice"}, 1_000
      assert auth_req_id == ack.auth_req_id
    end

    test "async notify callback receives the request-scoped config" do
      test_pid = self()

      config =
        config(
          schema_prefix: "tenant_notify",
          notify_ciba_user: fn _auth_req_id, _request, _subject ->
            send(test_pid, {:notify_config, Config.request_config()})
            :ok
          end
        )

      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      assert {:ok, _ack} =
               BackchannelAuthentication.request(config, request(poll_client(), params))

      assert_receive {:notify_config, ^config}, 1_000
    end

    test "an explicit notification error is observable while the request remains pending" do
      test_pid = self()

      notify = fn auth_req_id, _request, _subject ->
        send(test_pid, {:notify_started, self(), auth_req_id})

        receive do
          :finish_notification -> {:error, :gateway_secret}
        end
      end

      config = config(notify_ciba_user: notify)
      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      log =
        capture_log(fn ->
          assert {:ok, ack} =
                   BackchannelAuthentication.request(config, request(poll_client(), params))

          Process.put(:failed_notify_auth_req_id, ack.auth_req_id)

          assert_receive {:notify_started, task_pid, auth_req_id}, 1_000
          assert auth_req_id == ack.auth_req_id

          monitor = Process.monitor(task_pid)
          send(task_pid, :finish_notification)
          assert_receive {:DOWN, ^monitor, :process, ^task_pid, :normal}, 1_000
          Logger.flush()
        end)

      auth_req_id = Process.delete(:failed_notify_auth_req_id)

      assert log =~
               "AttestoPhoenix notify_ciba_user callback failed; authentication request remains pending"

      refute log =~ "gateway_secret"
      refute log =~ auth_req_id

      assert {:error, :authorization_pending} =
               CIBA.redeem(Store, auth_req_id, %{client_id: "cli-1"}, [])
    end

    test "an unexpected notification result is observable while the request remains pending" do
      test_pid = self()

      notify = fn auth_req_id, _request, _subject ->
        send(test_pid, {:notify_started, self(), auth_req_id})

        receive do
          :finish_notification -> :error
        end
      end

      config = config(notify_ciba_user: notify)
      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      log =
        capture_log(fn ->
          assert {:ok, ack} =
                   BackchannelAuthentication.request(config, request(poll_client(), params))

          Process.put(:unexpected_notify_auth_req_id, ack.auth_req_id)

          assert_receive {:notify_started, task_pid, auth_req_id}, 1_000
          assert auth_req_id == ack.auth_req_id

          monitor = Process.monitor(task_pid)
          send(task_pid, :finish_notification)
          assert_receive {:DOWN, ^monitor, :process, ^task_pid, :normal}, 1_000
          Logger.flush()
        end)

      auth_req_id = Process.delete(:unexpected_notify_auth_req_id)

      assert log =~
               "AttestoPhoenix notify_ciba_user callback failed; authentication request remains pending"

      refute log =~ auth_req_id

      assert {:error, :authorization_pending} =
               CIBA.redeem(Store, auth_req_id, %{client_id: "cli-1"}, [])
    end
  end

  describe "request/2 request-shape errors (CIBA §13)" do
    test "a missing hint is invalid_request" do
      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config(),
                 request(poll_client(), %{"scope" => "openid"})
               )
    end

    test "more than one hint is invalid_request" do
      params = %{"scope" => "openid", "login_hint" => "a@x", "id_token_hint" => "b@x"}

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(config(), request(poll_client(), params))
    end

    test "a scope without openid is invalid_scope" do
      params = %{"scope" => "profile", "login_hint" => "alice@example.test"}

      assert {:error, %OAuthError{error: :invalid_scope}} =
               BackchannelAuthentication.request(config(), request(poll_client(), params))
    end

    test "a client whose delivery mode is not advertised is unauthorized_client" do
      client = poll_client(%{ciba: %{token_delivery_mode: :push}})

      assert {:error, %OAuthError{error: :unauthorized_client}} =
               BackchannelAuthentication.request(
                 config(),
                 request(client, %{"scope" => "openid", "login_hint" => "alice@example.test"})
               )
    end

    test "a client not registered for CIBA is unauthorized_client" do
      client = %{id: "cli-1", ciba: %{}}

      assert {:error, %OAuthError{error: :unauthorized_client}} =
               BackchannelAuthentication.request(
                 config(),
                 request(client, %{"scope" => "openid", "login_hint" => "alice@example.test"})
               )
    end

    test "a request naming no resource stores the host's default (resource_indicators :default_resources_for)" do
      default = "https://api.example.com/mcp/reports"
      test_pid = self()

      config =
        config(
          scopes_supported: ["openid", "profile"],
          resource_indicators: [
            allowed_resources: [default],
            default_resources_for: fn client, scope ->
              send(test_pid, {:default_resources_for, client, scope})
              [default]
            end
          ]
        )

      params = %{"scope" => "openid profile", "login_hint" => "alice@example.test"}
      assert {:ok, ack} = BackchannelAuthentication.request(config, request(poll_client(), params))

      assert {:ok, %{data: %{resource: [^default]}}} = Store.lookup(Attesto.Secret.hash(ack.auth_req_id))
      assert_received {:default_resources_for, %{id: "cli-1"}, ["openid", "profile"]}
    end

    test "a default resource outside client policy is invalid_target and is not stored" do
      config =
        config(
          scopes_supported: ["openid"],
          resource_indicators: [default_resources_for: fn _client, _scope -> ["https://unserved.example/api"] end]
        )

      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      assert {:error, %OAuthError{error: :invalid_target, status: 400}} =
               BackchannelAuthentication.request(config, request(poll_client(), params))

      assert :ets.info(Store, :size) == 0
    end

    test "a malformed default resource is invalid_target, logged, and not stored" do
      config =
        config(
          scopes_supported: ["openid"],
          resource_indicators: [default_resources_for: fn _client, _scope -> ["not a uri"] end]
        )

      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:error, %OAuthError{error: :invalid_target, status: 400}} =
                   BackchannelAuthentication.request(config, request(poll_client(), params))
        end)

      assert log =~ "default_resources_for returned an entry that is not an absolute resource URI"
      assert :ets.info(Store, :size) == 0
    end

    test "a default resource callback that breaks its return contract raises" do
      config =
        config(
          scopes_supported: ["openid"],
          resource_indicators: [default_resources_for: fn _client, _scope -> :reports end]
        )

      params = %{"scope" => "openid", "login_hint" => "alice@example.test"}

      assert_raise RuntimeError, ~r/violated its return contract/, fn ->
        BackchannelAuthentication.request(config, request(poll_client(), params))
      end
    end

    test "an explicit resource is stored as requested and the default callback is not invoked" do
      explicit = "https://api.example.com/accounts"
      test_pid = self()

      config =
        config(
          resource_indicators: [
            allowed_resources: [explicit],
            default_resources_for: fn _client, _scope ->
              send(test_pid, :default_resources_for)
              ["https://unserved.example/api"]
            end
          ]
        )

      params = %{"scope" => "openid", "login_hint" => "alice@example.test", "resource" => explicit}
      assert {:ok, ack} = BackchannelAuthentication.request(config, request(poll_client(), params))

      assert {:ok, %{data: %{resource: [^explicit]}}} = Store.lookup(Attesto.Secret.hash(ack.auth_req_id))
      refute_received :default_resources_for
    end

    test "a syntactically valid resource outside client policy is invalid_target and is not stored" do
      params = %{
        "scope" => "openid",
        "login_hint" => "alice@example.test",
        "resource" => "https://unserved.example/api"
      }

      assert {:error, %OAuthError{error: :invalid_target, status: 400}} =
               BackchannelAuthentication.request(config(), request(poll_client(), params))

      assert :ets.info(Store, :size) == 0
    end

    test "an acr_values entry with a control character or over 255 bytes is invalid_request and is not stored" do
      for acr_values <- [
            "urn:acr:silver a" <> <<0>> <> "b",
            "urn:acr:silver " <> String.duplicate("a", 256),
            "urn:acr:" <> <<1>> <> "silver"
          ] do
        params = %{"scope" => "openid", "login_hint" => "alice@example.test", "acr_values" => acr_values}

        assert {:error, %OAuthError{error: :invalid_request, status: 400}} =
                 BackchannelAuthentication.request(config(), request(poll_client(), params))
      end

      assert :ets.info(Store, :size) == 0

      params = %{
        "scope" => "openid",
        "login_hint" => "alice@example.test",
        "acr_values" => "urn:acr:silver " <> String.duplicate("a", 255)
      }

      assert {:ok, %{auth_req_id: _}} = BackchannelAuthentication.request(config(), request(poll_client(), params))
    end
  end

  describe "request/2 hint resolution (host callback)" do
    test "an unknown user maps to unknown_user_id" do
      config = config(authenticate_ciba_user: fn _ -> {:error, :unknown_user_id} end)

      assert {:error, %OAuthError{error: :unknown_user_id, status: 400}} =
               BackchannelAuthentication.request(
                 config,
                 request(poll_client(), %{
                   "scope" => "openid",
                   "login_hint" => "ghost@example.test"
                 })
               )
    end

    test "a missing user_code maps to missing_user_code" do
      config = config(authenticate_ciba_user: fn _ -> {:error, :missing_user_code} end)

      assert {:error, %OAuthError{error: :missing_user_code}} =
               BackchannelAuthentication.request(
                 config,
                 request(poll_client(), %{
                   "scope" => "openid",
                   "login_hint" => "alice@example.test"
                 })
               )
    end

    test "an unexpected user-resolution failure is loud and stores no authentication request" do
      config = config(authenticate_ciba_user: fn _ -> {:error, :store_unavailable} end)

      error =
        assert_raise RuntimeError, fn ->
          BackchannelAuthentication.request(
            config,
            request(poll_client(), %{"scope" => "openid", "login_hint" => "alice@example.test"})
          )
        end

      assert Exception.message(error) ==
               "AttestoPhoenix.Config :authenticate_ciba_user callback violated its return contract"

      refute Exception.message(error) =~ "store_unavailable"
      assert :ets.info(Store, :size) == 0
    end
  end

  describe "request/2 signed authentication request (§7.1.1, FAPI-CIBA Draft 04 §4.1.1)" do
    test "accepts a valid ES256-signed request and rejects an unsigned one when required" do
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      config = config(ciba: [enabled: true, require_signed_request: true])

      jwt =
        signed_request(jwk, %{
          "iss" => "cli-1",
          "aud" => @issuer,
          "scope" => "openid",
          "login_hint" => "alice@example.test"
        })

      assert {:ok, ack} =
               BackchannelAuthentication.request(config, request(client, %{"request" => jwt}))

      assert is_binary(ack.auth_req_id)

      # A plain (unsigned) request is rejected when signing is mandatory.
      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config,
                 request(client, %{"scope" => "openid", "login_hint" => "alice@example.test"})
               )
    end

    test "authorizes and persists resources from a signed authentication request" do
      resource = "https://api.example.com/ciba"
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      jwt = signed_request(jwk, Map.put(signed_claims(), "resource", [resource]))

      config =
        config(
          ciba: [enabled: true, require_signed_request: true],
          resource_indicators: [allowed_resources: [resource]]
        )

      assert {:ok, ack} =
               BackchannelAuthentication.request(config, request(client, %{"request" => jwt}))

      assert {:ok, %{data: %{resource: [^resource]}}} =
               Store.lookup(Attesto.Secret.hash(ack.auth_req_id))
    end

    test "a signed request cannot bypass per-client resource policy" do
      resource = "https://unserved.example/ciba"
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      jwt = signed_request(jwk, Map.put(signed_claims(), "resource", resource))
      config = config(ciba: [enabled: true, require_signed_request: true])

      assert {:error, %OAuthError{error: :invalid_target}} =
               BackchannelAuthentication.request(config, request(client, %{"request" => jwt}))

      assert :ets.info(Store, :size) == 0
    end

    test "accepts the request-object media type with randomized casing" do
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      jwt =
        signed_request(
          jwk,
          signed_claims(),
          "ES256",
          %{"typ" => "OautH-auThZ-REQ+jWt"}
        )

      assert {:ok, %{auth_req_id: auth_req_id}} =
               BackchannelAuthentication.request(
                 config(ciba: [enabled: true, require_signed_request: true]),
                 request(client, %{"request" => jwt})
               )

      assert is_binary(auth_req_id)
    end

    test "rejects a repeated signed request through the configured replay boundary" do
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      counter = :atomics.new(1, [])
      parent = self()

      replay_check = fn key, ttl ->
        send(parent, {:ciba_replay_key, key, ttl})
        if :atomics.add_get(counter, 1, 1) == 1, do: :ok, else: {:error, :replay}
      end

      config =
        config(
          ciba: [enabled: true, require_signed_request: true],
          replay_check: replay_check
        )

      request = request(client, %{"request" => signed_request(jwk, signed_claims())})

      assert {:ok, _ack} = BackchannelAuthentication.request(config, request)

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(config, request)

      assert_receive {:ciba_replay_key, first_key, first_ttl}
      assert_receive {:ciba_replay_key, second_key, second_ttl}
      assert first_key == second_key
      assert String.starts_with?(first_key, "ciba:")
      assert byte_size(first_key) == 48
      assert first_ttl in 1..300
      assert second_ttl in 1..first_ttl
    end

    test "scopes bounded replay keys by client even for a long shared jti" do
      shared_jti = String.duplicate("long-jti-", 512)
      parent = self()

      replay_check = fn key, _ttl ->
        send(parent, {:client_scoped_replay_key, key})
        :ok
      end

      config =
        config(
          ciba: [enabled: true, require_signed_request: true],
          replay_check: replay_check
        )

      {first_jwk, first_public} = es256_key()
      {second_jwk, second_public} = es256_key()

      first_client = es256_client("client-one", first_public)
      second_client = es256_client("client-two", second_public)

      first_jwt =
        signed_request(first_jwk, Map.put(signed_claims("client-one"), "jti", shared_jti))

      second_jwt =
        signed_request(second_jwk, Map.put(signed_claims("client-two"), "jti", shared_jti))

      assert {:ok, _ack} =
               BackchannelAuthentication.request(
                 config,
                 request(first_client, %{"request" => first_jwt})
               )

      assert {:ok, _ack} =
               BackchannelAuthentication.request(
                 config,
                 request(second_client, %{"request" => second_jwt})
               )

      assert_receive {:client_scoped_replay_key, first_key}
      assert_receive {:client_scoped_replay_key, second_key}
      assert byte_size(first_key) == 48
      assert byte_size(second_key) == 48
      refute first_key == second_key
    end

    test "rejects an optional signed request when replay protection is unavailable" do
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      config = config(ciba: [enabled: true], replay_check: nil)
      request = request(client, %{"request" => signed_request(jwk, signed_claims())})

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(config, request)
    end

    test "raises a clear configuration error for an invalid replay callback result" do
      {jwk, pub_map} = es256_key()

      client = %{
        id: "cli-1",
        jwks: %{"keys" => [pub_map]},
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
      }

      config =
        config(
          ciba: [enabled: true, require_signed_request: true],
          replay_check: fn _key, _ttl -> :unexpected end
        )

      request = request(client, %{"request" => signed_request(jwk, signed_claims())})

      assert_raise ArgumentError, ~r/:replay_check must return :ok or/, fn ->
        BackchannelAuthentication.request(config, request)
      end
    end

    test "rejects weak PS256 under default, narrowed FAPI, and explicit non-FAPI policies" do
      jwk = JOSE.JWK.generate_key({:rsa, 1024})
      client = signing_client(jwk, "PS256")
      jwt = signed_request(jwk, signed_claims(), "PS256")
      request = request(client, %{"request" => jwt})

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config(ciba: [enabled: true, require_signed_request: true]),
                 request
               )

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config(
                   ciba: [
                     enabled: true,
                     require_signed_request: true,
                     request_signing_algs: ["PS256"],
                     enforce_fapi_alg_policy: true
                   ]
                 ),
                 request
               )

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config(
                   ciba: [
                     enabled: true,
                     require_signed_request: true,
                     request_signing_algs: ["PS256"]
                   ]
                 ),
                 request
               )
    end

    test "legacy EdDSA over Ed448 requires an explicit non-FAPI policy" do
      enable_ed448_support()
      jwk = JOSE.JWK.generate_key({:okp, :Ed448})
      client = signing_client(jwk, "EdDSA")
      jwt = signed_request(jwk, signed_claims(), "EdDSA")
      request = request(client, %{"request" => jwt})

      assert {:error, %OAuthError{error: :invalid_request}} =
               BackchannelAuthentication.request(
                 config(
                   ciba: [
                     enabled: true,
                     require_signed_request: true,
                     request_signing_algs: ["EdDSA"],
                     enforce_fapi_alg_policy: true
                   ]
                 ),
                 request
               )

      assert {:ok, _ack} =
               BackchannelAuthentication.request(
                 config(
                   ciba: [
                     enabled: true,
                     require_signed_request: true,
                     request_signing_algs: ["EdDSA"]
                   ]
                 ),
                 request
               )
    end
  end

  defp es256_key do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_, pub_map} = JOSE.JWK.to_public_map(jwk)
    {jwk, pub_map}
  end

  defp signing_client(jwk, alg) do
    {_, public} = JOSE.JWK.to_public_map(jwk)

    %{
      id: "cli-1",
      jwks: %{"keys" => [Map.merge(public, %{"alg" => alg, "kid" => JOSE.JWK.thumbprint(jwk)})]},
      ciba: %{token_delivery_mode: :poll, request_signing_alg: alg}
    }
  end

  defp es256_client(id, public) do
    %{
      id: id,
      jwks: %{"keys" => [Map.put(public, "alg", "ES256")]},
      ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
    }
  end

  defp signed_claims(client_id \\ "cli-1") do
    %{
      "iss" => client_id,
      "aud" => @issuer,
      "scope" => "openid",
      "login_hint" => "alice@example.test"
    }
  end

  defp signed_request(jwk, claims, alg \\ "ES256", protected \\ %{}) do
    now = System.system_time(:second)

    payload =
      Map.merge(
        %{
          "iat" => now,
          "nbf" => now,
          "exp" => now + 300,
          "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
        },
        claims
      )

    header = Map.put(protected, "alg", alg)
    Attesto.JWS.sign_compact_jwk(jwk, header, payload)
  end

  defp enable_ed448_support do
    previous = JOSE.crypto_fallback()
    JOSE.crypto_fallback(true)
    on_exit(fn -> JOSE.crypto_fallback(previous) end)
  end
end
