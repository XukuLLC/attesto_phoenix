defmodule AttestoPhoenix.DPoP.AdapterTest do
  @moduledoc false
  use ExUnit.Case, async: true

  import Plug.Test

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.DPoP.Adapter

  defmodule ReplayCallbacks do
    @moduledoc false

    def check(key, ttl), do: {key, ttl}
  end

  defmodule NonceCallbacks do
    @moduledoc false

    @behaviour Attesto.DPoP.NonceStore

    @impl true
    def issue(_ttl), do: raise("config-free issue/1 must not be called")

    @impl true
    def valid?(_nonce), do: raise("config-free valid?/1 must not be called")

    def issue(%Config{issuer: issuer}, ttl), do: "issued:#{issuer}:#{ttl}"
    def valid?(%Config{issuer: issuer}, nonce), do: nonce == "live:#{issuer}"
  end

  defmodule InvalidNonceCallbacks do
    @moduledoc false
    @behaviour Attesto.DPoP.NonceStore

    @impl true
    def issue(_ttl), do: {:error, :unavailable}

    @impl true
    def valid?(_nonce), do: {:error, :unavailable}
  end

  defmodule CertificateCallbacks do
    @moduledoc false

    def cert_der(conn, marker), do: marker <> conn.request_path
  end

  defmodule HtuCallbacks do
    @moduledoc false

    def htu(conn), do: "https://configured.example" <> conn.request_path
  end

  defp config(overrides) do
    struct!(
      Config,
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://api.example.com",
          keystore: __MODULE__,
          repo: __MODULE__,
          load_client: fn _ -> {:error, :not_found} end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _, _ -> false end,
          load_principal: fn _ -> {:error, :not_found} end
        ],
        overrides
      )
    )
  end

  test "adapts replay and nonce callbacks while keeping deferred replay explicit" do
    config =
      config(
        replay_check: {ReplayCallbacks, :check},
        dpop_nonce_required: true,
        nonce_store: NonceCallbacks
      )

    input = %{http_method: "POST", http_uri: "https://issuer.example/oauth/token"}

    inline = Adapter.verification_opts(config, input, nonce_check: true)
    assert inline[:replay_check].("replay-key", 30) == {"replay-key", 30}
    assert inline[:nonce_check].("live:https://issuer.example") == :ok
    assert inline[:nonce_check].("stale") == {:error, :use_dpop_nonce}

    deferred = Adapter.verification_opts(config, input, replay_check: :deferred, nonce_check: true)
    refute Keyword.has_key?(deferred, :replay_check)
    assert deferred[:nonce_check].("live:https://issuer.example") == :ok
    assert deferred[:http_method] == "POST"
    assert deferred[:http_uri] == "https://issuer.example/oauth/token"
  end

  test "preserves the device proof method default and omits nonce unless requested" do
    opts = Adapter.verification_opts(config(replay_check: {ReplayCallbacks, :check}), %{}, http_method_default: "POST")

    assert opts[:http_method] == "POST"
    assert opts[:http_uri] == nil
    assert is_function(opts[:replay_check], 2)
    refute Keyword.has_key?(opts, :nonce_check)
    refute Keyword.has_key?(opts, :post_quantum)
  end

  test "enables post-quantum DPoP proof verification only when :post_quantum_signatures is true" do
    input = %{http_method: "POST", http_uri: "https://issuer.example/oauth/token"}

    classical_opts = Adapter.verification_opts(config([]), input)
    refute Keyword.has_key?(classical_opts, :post_quantum)

    pq_opts = Adapter.verification_opts(config(post_quantum_signatures: true), input)
    assert pq_opts[:post_quantum] == true
  end

  test "resolves protected-resource htu, replay, nonce, issuance, and certificate options" do
    config =
      config(
        replay_check: {ReplayCallbacks, :check},
        dpop_nonce_required: true,
        nonce_store: NonceCallbacks,
        mtls_enabled: true,
        cert_der: {CertificateCallbacks, :cert_der, ["from-mfa"]},
        trusted_proxies: [:loopback],
        htu: {HtuCallbacks, :htu}
      )

    opts = Adapter.protected_resource_opts(config)
    conn = conn(:get, "/reports")

    assert opts[:replay_check].("key", 5) == {"key", 5}
    assert opts[:nonce_check].("live:https://issuer.example") == :ok
    assert opts[:nonce_issue].() == "issued:https://issuer.example:300"
    assert opts[:cert_der].(conn) == "from-mfa/reports"
    assert opts[:htu].(conn) == "https://configured.example/reports"
  end

  test "propagates an AS-wide DPoP requirement to protected resources" do
    optional = Adapter.protected_resource_opts(config([]))
    refute Keyword.has_key?(optional, :dpop_bound_access_tokens_required)

    required =
      config(dpop_bound_access_tokens_required: true)
      |> Adapter.protected_resource_opts()

    assert required[:dpop_bound_access_tokens_required] == true
  end

  test "required nonce storage faults fail loudly instead of accepting a proof or emitting a malformed nonce" do
    opts =
      config(dpop_nonce_required: true, nonce_store: InvalidNonceCallbacks)
      |> Adapter.protected_resource_opts()

    assert_raise ArgumentError, ~r/nonce validity callback must return true or false/, fn ->
      opts[:nonce_check].("presented")
    end

    assert_raise ArgumentError, ~r/nonce issue callback must return a non-empty string/, fn ->
      opts[:nonce_issue].()
    end
  end

  test "legacy certificate extraction cannot constrain a token from an untrusted socket peer" do
    config =
      config(
        mtls_enabled: true,
        cert_der: {CertificateCallbacks, :cert_der, ["forged"]},
        trusted_proxies: ["10.0.0.0/8"]
      )

    opts = Adapter.protected_resource_opts(config)
    assert opts[:cert_der].(conn(:get, "/reports")) == nil
  end

  test "protected-resource htu follows :resource_origin, not the request authority" do
    opts = Adapter.protected_resource_opts(config(resource_origin: "https://api.example.com/", trusted_proxies: [:any]))

    proxied =
      :get
      |> conn("http://internal.example:4000/reports?page=1")
      |> Plug.Conn.put_req_header("x-forwarded-host", "other.example")
      |> Plug.Conn.put_req_header("x-forwarded-proto", "https")

    assert opts[:htu].(proxied) == "https://api.example.com/reports"
    refute Keyword.has_key?(opts, :origin)
  end

  test "protected-resource htu is omitted without :resource_origin or :htu" do
    opts = Adapter.protected_resource_opts(config([]))

    refute Keyword.has_key?(opts, :htu)
  end

  test "protected-resource replay is disabled with DPoP disabled" do
    opts = Adapter.protected_resource_opts(config(dpop_enabled: false, resource_origin: "https://api.example.com"))

    refute Keyword.has_key?(opts, :replay_check)
    assert is_function(opts[:htu], 1)
  end

  test "verify_proof/4 fails closed when http_uri resolves to nil instead of raising" do
    cfg = config(htu: {__MODULE__, :nil_htu})
    input = %{http_method: "POST", http_uri: nil}

    assert {:error, :invalid_http_uri} = Adapter.verify_proof(cfg, "not.a.proof", input)
  end
end
