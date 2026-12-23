alias AttestoPhoenix.ConsumerWithoutReq, as: Consumer
alias AttestoPhoenix.DiagnosticsSupervisor
alias AttestoPhoenix.Store.Sweeper
alias AttestoPhoenix.Store.Sweeper.Lifecycle
alias AttestoPhoenix.Store.Sweeper.Registration
alias AttestoPhoenix.Store.Sweeper.Signal

defmodule AttestoPhoenix.ConsumerWithoutReq do
  defmodule Adapter do
    def fetch(_url, _opts), do: {:error, :not_called}
    def post(_url, _body), do: {:error, :not_called}
    def post(_url, _token, _request_id), do: {:error, :not_called}
  end

  defmodule Store do
    @behaviour Attesto.LogoutSessionStore

    @impl true
    def record(_entry), do: :ok

    @impl true
    def targets(_criteria), do: []

    @impl true
    def delete(_criteria), do: :ok

    @impl true
    def take_targets(_criteria), do: []

    @impl true
    def lease_targets(_criteria, _lease_id, _now, _lease_expires_at), do: []

    @impl true
    def acknowledge_targets(_lease_id, _delivery_ids), do: :ok

    @impl true
    def release_targets(_lease_id, _delivery_ids), do: :ok
  end

  # This script constructs configurations only. If a request ever reaches this
  # placeholder, fail closed instead of pretending to provide replay storage.
  def replay_check(_key, _ttl), do: raise("minimum-consumer replay callback was invoked")

  def eventually!(check, attempts \\ 100)

  def eventually!(check, attempts) when is_function(check, 0) and attempts > 0 do
    if check.() do
      :ok
    else
      Process.sleep(10)
      eventually!(check, attempts - 1)
    end
  end

  def eventually!(_check, 0), do: raise("condition did not become true")

  def config(overrides \\ []) do
    base = [
      issuer: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      repo: __MODULE__.Repo,
      audience: "https://api.example",
      load_client: fn _client_id -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _client, _secret -> false end,
      load_principal: fn _subject -> {:error, :not_found} end
    ]

    AttestoPhoenix.Config.new(Keyword.merge(base, overrides))
  end

  def assert_req_failure!(label, config_path, overrides) do
    config(overrides)
  rescue
    error in ArgumentError ->
      message = Exception.message(error)

      if !(String.contains?(message, config_path) and
             String.contains?(message, "optional Req dependency is unavailable")) do
        raise "#{label} raised the wrong error: #{message}"
      end
  else
    _config ->
      raise "#{label} accepted a bundled Req adapter when Req is absent"
  end
end

if !Code.ensure_loaded?(AttestoPhoenix) do
  raise "attesto_phoenix did not compile"
end

for module <- [:"Elixir.Req", :"Elixir.Igniter", :"Elixir.OpenApiSpex"] do
  if Code.ensure_loaded?(module) do
    raise "the optional #{inspect(module)} dependency was unexpectedly resolved"
  end
end

for module <- [
      :"Elixir.AttestoPhoenix.BackChannelLogout",
      :"Elixir.AttestoPhoenix.CIBAPing",
      :"Elixir.AttestoPhoenix.ClientIdMetadata.Fetcher",
      # The installer deliberately retains its no-Igniter fallback task.
      :"Elixir.Mix.Tasks.AttestoPhoenix.Install",
      :"Elixir.Mix.Tasks.AttestoPhoenix.Install.Docs"
    ] do
  if !Code.ensure_loaded?(module) do
    raise "expected #{inspect(module)} to compile"
  end
end

for module <- [
      :"Elixir.AttestoPhoenix.BackChannelLogout.Req",
      :"Elixir.AttestoPhoenix.CIBAPing.Req",
      :"Elixir.AttestoPhoenix.ClientIdMetadata.Fetcher.Req",
      :"Elixir.AttestoPhoenix.OpenAPI.TokenEndpoint"
    ] do
  if Code.ensure_loaded?(module) do
    raise "expected #{inspect(module)} to be omitted with its optional dependency"
  end
end

case Application.ensure_all_started(:attesto_phoenix) do
  {:ok, _started} -> :ok
  {:error, reason} -> raise "attesto_phoenix application failed to start: #{inspect(reason)}"
end

for process_name <- [
      DiagnosticsSupervisor,
      Signal,
      Lifecycle,
      Registration
    ] do
  if !is_pid(Process.whereis(process_name)) do
    raise "expected #{inspect(process_name)} to be running"
  end
end

# A host-owned cleanup worker remains acknowledged across a package application
# restart in the same VM. The registration is tied to the live PID, so a worker
# restart or a new node still requires registration from the host's init path.
restart_target = {Consumer.Repo, "minimum_consumer_restart"}
cleanup_worker = spawn(fn -> Process.sleep(:infinity) end)
:ok = Sweeper.register_cleanup_worker(restart_target, cleanup_worker)

if !Sweeper.running?(restart_target) do
  raise "cleanup worker was not acknowledged before application restart"
end

:ok = Application.stop(:attesto_phoenix)

case Application.ensure_all_started(:attesto_phoenix) do
  {:ok, _started} -> :ok
  {:error, reason} -> raise "attesto_phoenix application failed to restart: #{inspect(reason)}"
end

Consumer.eventually!(fn -> Sweeper.running?(restart_target) end)
Process.exit(cleanup_worker, :kill)
Consumer.eventually!(fn -> not Sweeper.running?(restart_target) end)

# Every feature remains Req-free while disabled or while its outbound path is
# unused. These are real Config.new/1 calls in a dependency graph without Req.
default_config = Consumer.config()

if default_config.client_auth_enforce_fapi_alg_policy != true or
     "Ed25519" not in default_config.client_auth_signing_algs do
  raise "default client-authentication FAPI policy or exact Ed25519 metadata is missing"
end

explicit_client_policy = Consumer.config(client_auth_signing_algs: ["PS256"])

if explicit_client_policy.client_auth_enforce_fapi_alg_policy != false do
  raise "an explicit client-authentication algorithm list did not preserve non-FAPI policy intent"
end

if AttestoPhoenix.Config.ciba(default_config)[:enforce_fapi_alg_policy] != true do
  raise "default CIBA configuration did not retain FAPI key enforcement"
end

explicit_ciba_policy = Consumer.config(ciba: [request_signing_algs: ["EdDSA"]])

if AttestoPhoenix.Config.ciba(explicit_ciba_policy)[:enforce_fapi_alg_policy] != false do
  raise "an explicit CIBA algorithm list did not preserve non-FAPI policy intent"
end

Consumer.config(
  logout: [enabled: true],
  terminate_session: fn _conn, _params -> :ok end
)

Consumer.config(
  ciba: [enabled: true, delivery_modes: [:poll]],
  ciba_store: Consumer.Store,
  replay_check: {Consumer, :replay_check},
  authenticate_ciba_user: fn _request -> {:error, :not_found} end
)

Consumer.config(
  jwt_bearer: [
    enabled: true,
    issuers: %{"https://assertions.example" => [jwks: %{"keys" => []}]}
  ],
  resolve_jwt_bearer_subject: fn _claims -> {:error, :not_found} end
)

Consumer.config(
  jwt_bearer: [enabled: true, jwks_resolver: fn _issuer, _opts -> {:ok, %{"keys" => []}} end],
  resolve_jwt_bearer_subject: fn _claims -> {:error, :not_found} end
)

Consumer.config(
  jwt_bearer: [
    enabled: true,
    resolve_trusted_issuer: fn
      "https://assertions.example", _tenant, _client -> {:ok, [jwks: %{"keys" => []}], nil}
      _issuer, _tenant, _client -> {:error, :not_found}
    end
  ],
  resolve_jwt_bearer_subject: fn _claims, _tenant -> {:error, :not_found} end
)

# An active bundled adapter fails at config construction with an actionable
# error instead of waiting for the first outbound call to crash.
Consumer.assert_req_failure!(
  "Client ID Metadata",
  "client_id_metadata: [fetcher: ...]",
  client_id_metadata: [enabled: true]
)

Consumer.assert_req_failure!(
  "Back-Channel Logout",
  "logout: [http_client: ...]",
  logout: [enabled: true],
  logout_session_store: Consumer.Store,
  terminate_session: fn _conn, _params -> :ok end
)

Consumer.assert_req_failure!(
  "CIBA ping",
  "ciba_ping_http_client: ...",
  ciba: [enabled: true, delivery_modes: [:ping]],
  ciba_store: Consumer.Store,
  replay_check: {Consumer, :replay_check},
  authenticate_ciba_user: fn _request -> {:error, :not_found} end
)

Consumer.assert_req_failure!(
  "JWT bearer remote JWKS",
  "jwt_bearer: [jwks_fetcher: ...]",
  jwt_bearer: [
    enabled: true,
    issuers: %{"https://assertions.example" => [jwks_uri: "https://assertions.example/jwks"]}
  ],
  resolve_jwt_bearer_subject: fn _claims -> {:error, :not_found} end
)

Consumer.assert_req_failure!(
  "JWT bearer issuer discovery",
  "jwt_bearer: [jwks_fetcher: ...]",
  jwt_bearer: [
    enabled: true,
    issuers: %{"https://assertions.example" => []}
  ],
  resolve_jwt_bearer_subject: fn _claims -> {:error, :not_found} end
)

# A host-supplied adapter keeps all four enabled call paths independent of Req.
Consumer.config(
  client_id_metadata: [enabled: true, fetcher: Consumer.Adapter],
  logout: [enabled: true, http_client: Consumer.Adapter],
  logout_session_store: Consumer.Store,
  terminate_session: fn _conn, _params -> :ok end,
  ciba: [enabled: true, delivery_modes: [:ping]],
  ciba_store: Consumer.Store,
  replay_check: {Consumer, :replay_check},
  ciba_ping_http_client: Consumer.Adapter,
  authenticate_ciba_user: fn _request -> {:error, :not_found} end,
  jwt_bearer: [
    enabled: true,
    jwks_fetcher: Consumer.Adapter,
    issuers: %{"https://assertions.example" => [jwks_uri: "https://assertions.example/jwks"]}
  ],
  resolve_jwt_bearer_subject: fn _claims -> {:error, :not_found} end
)

IO.puts("attesto_phoenix compiled and validated optional paths without Req")
