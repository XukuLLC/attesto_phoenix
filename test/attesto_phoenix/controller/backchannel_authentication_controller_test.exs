defmodule AttestoPhoenix.Controller.BackchannelAuthenticationControllerTest do
  @moduledoc """
  Tests for the CIBA backchannel authentication endpoint (OpenID Connect CIBA
  Core 1.0 §7.1). Exercises the controller-owned framing: confidential client
  authentication (FAPI-CIBA Draft 04 §4.1.1), the §7.3 acknowledgement body, and §13
  error rendering. Host policy is a real `%AttestoPhoenix.Config{}` resolved
  from the application environment, as a deployment supplies it.
  """
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.CIBAStore.ETS, as: Store
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.BackchannelAuthenticationController, as: Controller
  alias AttestoPhoenix.Store.EctoCIBAStore
  alias Ecto.Adapters.SQL.Sandbox

  @config_key AttestoPhoenix.Config
  @path "/oauth/bc-authorize"

  defmodule Keystore do
    @moduledoc false
  end

  defmodule Repo do
    @moduledoc false
  end

  setup do
    start_supervised!(Store)
    Store.reset()

    {jwk, pub_map} = es256_key()
    Application.put_env(:attesto_phoenix, :test_jwk, jwk)

    client = %{
      id: "cli-1",
      secret: "s3cr3t",
      token_endpoint_auth_method: "client_secret_basic",
      jwks: %{"keys" => [pub_map]},
      ciba: %{token_delivery_mode: :poll}
    }

    ping_client = %{client | id: "ping-1", ciba: %{token_delivery_mode: :ping}}

    signed_client = %{
      client
      | id: "signed-1",
        ciba: %{token_delivery_mode: :poll, request_signing_alg: "ES256"}
    }

    prev_otp = Application.get_env(:attesto_phoenix, :otp_app)
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    base = [
      issuer: "https://issuer.example",
      audience: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      repo: __MODULE__.Repo,
      client_auth_method: fn client -> client.token_endpoint_auth_method end,
      load_client: fn
        "cli-1" -> {:ok, client}
        "ping-1" -> {:ok, ping_client}
        "signed-1" -> {:ok, signed_client}
        _ -> {:error, :not_found}
      end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn
        %{secret: s}, given -> s == given
        _no_secret, _given -> false
      end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_public?: fn c -> Map.get(c, :public?, false) end,
      client_id: fn c -> Map.get(c, :id) end,
      client_jwks: fn c -> Map.get(c, :jwks) end,
      client_ciba_registration: fn c -> Map.get(c, :ciba, %{}) end,
      authenticate_ciba_user: fn _ -> {:ok, "user:alice"} end,
      require_https: false,
      ciba_store: Store,
      replay_check: fn _key, _ttl -> :ok end,
      ciba: [enabled: true]
    ]

    Application.put_env(:attesto_phoenix, @config_key, base)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, @config_key)
      Application.delete_env(:attesto_phoenix, :test_jwk)

      if prev_otp,
        do: Application.put_env(:attesto_phoenix, :otp_app, prev_otp),
        else: Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    {:ok, config_opts: base}
  end

  test "poll happy path returns the §7.3 acknowledgement" do
    conn =
      call(%{"scope" => "openid profile", "login_hint" => "alice@example.test"}, [basic("cli-1", "s3cr3t")])

    assert conn.status == 200
    body = body(conn)
    assert is_binary(body["auth_req_id"])
    assert body["expires_in"] == 120
    assert body["interval"] == 5
    # No-store cache headers (CIBA §7.3 / RFC 7234 §5.2).
    assert get_resp_header(conn, "cache-control") == ["no-store"]
  end

  test "ping happy path carries the client_notification_token" do
    params = %{
      "scope" => "openid",
      "login_hint" => "alice@example.test",
      "client_notification_token" => "abcdefghijklmnopqrstuvwxyz"
    }

    conn = call(params, [basic("ping-1", "s3cr3t")])
    assert conn.status == 200
    assert is_binary(body(conn)["auth_req_id"])
  end

  @tag :ecto
  test "ping persists the complete 1024-character notification token in PostgreSQL", %{config_opts: config_opts} do
    owner = Sandbox.start_owner!(AttestoPhoenix.TestRepo, shared: true)
    on_exit(fn -> Sandbox.stop_owner(owner) end)

    opts =
      config_opts
      |> Keyword.put(:repo, AttestoPhoenix.TestRepo)
      |> Keyword.put(:ciba_store, EctoCIBAStore)

    Application.put_env(:attesto_phoenix, @config_key, opts)
    token = String.duplicate("A", 1024)

    params = %{
      "scope" => "openid",
      "login_hint" => "alice@example.test",
      "client_notification_token" => token
    }

    conn = call(params, [basic("ping-1", "s3cr3t")])
    assert conn.status == 200
    auth_req_id = body(conn)["auth_req_id"]

    Config.with_request_config(Config.new(opts), fn ->
      assert {:ok, entry} = EctoCIBAStore.lookup(Attesto.Secret.hash(auth_req_id))
      assert entry.data.client_notification_token == token
      assert entry.data.delivery_mode == :ping
    end)

    conn = call(Map.put(params, "client_notification_token", token <> "A"), [basic("ping-1", "s3cr3t")])
    assert conn.status == 400
    assert body(conn)["error"] == "invalid_request"
  end

  test "a request with no client credentials is rejected (invalid_client, confidential-only)" do
    conn = call(%{"scope" => "openid", "login_hint" => "alice@example.test"}, [])
    assert conn.status in [400, 401]
    assert body(conn)["error"] == "invalid_client"
  end

  test "private_key_jwt rejects a weak PS256 key under the default FAPI policy", %{config_opts: config_opts} do
    client_key = JOSE.JWK.generate_key({:rsa, 1024})

    client = %{
      id: "cli-1",
      token_endpoint_auth_method: "private_key_jwt",
      jwks: %{"keys" => [public_jwk(client_key, "PS256")]},
      ciba: %{token_delivery_mode: :poll}
    }

    opts = Keyword.put(config_opts, :load_client, fn "cli-1" -> {:ok, client} end)
    Application.put_env(:attesto_phoenix, @config_key, opts)

    params = %{
      "scope" => "openid",
      "login_hint" => "alice@example.test",
      "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
      "client_assertion" => client_assertion(client_key, "PS256")
    }

    conn = call(params, [])
    assert conn.status == 400
    assert body(conn)["error"] == "invalid_client"
  end

  test "a missing hint is invalid_request" do
    conn = call(%{"scope" => "openid"}, [basic("cli-1", "s3cr3t")])
    assert conn.status == 400
    assert body(conn)["error"] == "invalid_request"
  end

  test "rejects every non-empty query string, including unrelated parameters" do
    params = %{"scope" => "openid", "login_hint" => "alice@example.test"}
    conn = call(params, [basic("cli-1", "s3cr3t")], @path <> "?unrelated=1")

    assert conn.status == 400

    assert body(conn) == %{
             "error" => "invalid_request",
             "error_description" => "request parameters must be sent in the request body, not the query string"
           }
  end

  test "accepts a signed authentication request (§7.1.1)" do
    jwt =
      signed_request(%{
        "iss" => "signed-1",
        "aud" => "https://issuer.example",
        "scope" => "openid",
        "login_hint" => "alice@example.test"
      })

    conn = call(%{"request" => jwt}, [basic("signed-1", "s3cr3t")])
    assert conn.status == 200
    assert is_binary(body(conn)["auth_req_id"])
  end

  defp call(params, headers, path \\ @path) do
    conn =
      :post
      |> conn(path, params)
      |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
      |> put_req_header("content-type", "application/x-www-form-urlencoded")

    conn = Enum.reduce(headers, conn, fn {k, v}, c -> put_req_header(c, k, v) end)
    Controller.create(conn, params)
  end

  defp basic(id, secret), do: {"authorization", "Basic " <> Base.encode64(id <> ":" <> secret)}

  defp body(conn), do: JSON.decode!(conn.resp_body)

  defp client_assertion(jwk, alg) do
    now = System.system_time(:second)

    claims = %{
      "iss" => "cli-1",
      "sub" => "cli-1",
      "aud" => "https://issuer.example",
      "iat" => now,
      "exp" => now + 60,
      "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    }

    header = %{"alg" => alg, "kid" => JOSE.JWK.thumbprint(jwk)}
    {_header, compact} = jwk |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    compact
  end

  defp public_jwk(jwk, alg) do
    {_kty, map} = JOSE.JWK.to_public_map(jwk)
    Map.merge(map, %{"kid" => JOSE.JWK.thumbprint(jwk), "alg" => alg, "use" => "sig"})
  end

  defp es256_key do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_, pub_map} = JOSE.JWK.to_public_map(jwk)
    {jwk, pub_map}
  end

  defp signed_request(claims) do
    jwk = Application.fetch_env!(:attesto_phoenix, :test_jwk)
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

    {_, compact} = JOSE.JWS.compact(JOSE.JWT.sign(jwk, %{"alg" => "ES256"}, payload))
    compact
  end
end
