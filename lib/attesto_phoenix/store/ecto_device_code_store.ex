defmodule AttestoPhoenix.Store.EctoDeviceCodeStore do
  @moduledoc """
  Ecto/Postgres implementation of `Attesto.DeviceCodeStore`.

  Every state transition is a single guarded atomic statement, so the RFC 8628
  device-code state machine is race-free across nodes:

    * `approve/3` / `deny/2` — `UPDATE ... WHERE status = 'pending' AND
      expires_at > $now RETURNING`, so
      the user's decision is taken exactly once even under concurrent posts.
    * `poll/2` — one conditional `UPDATE ... SET last_polled_at = now WHERE
      device_code_hash = $1 AND (last_polled_at IS NULL OR last_polled_at <=
      now - interval) RETURNING`, enforcing the §3.5 minimum poll interval and
      reading the row's state in the same statement (no read-then-write race
      against a concurrent approval). A zero-row result is disambiguated as
      `slow_down` vs unknown by one follow-up existence check (both are non-mint
      outcomes, so it is not a security race).
    * `consume/2` — `UPDATE ... SET status = 'consumed' WHERE status = 'approved'
      AND expires_at > $now RETURNING`, so only an approved, unexpired code
      mints one token family.

  Backs the schema `AttestoPhoenix.Schema.DeviceCode`. Only the device code's
  hash is stored; `user_code` is stored normalized.
  """

  @behaviour Attesto.DeviceCodeStore

  import Ecto.Query, only: [dynamic: 2, from: 2]

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Schema.DeviceCode
  alias AttestoPhoenix.Store.Ecto, as: StoreEcto
  alias AttestoPhoenix.Store.PendingDecision

  @admission_lock_namespace 0x4154_4443
  @invalid_approval_claims "device-code approval has invalid granted claims"

  @impl Attesto.DeviceCodeStore
  @spec put(Attesto.DeviceCodeStore.entry()) :: :ok | {:error, :user_code_taken}
  def put(%{device_code_hash: hash, user_code: user_code} = record) when is_binary(hash) and is_binary(user_code) do
    {repo, prefix} = StoreEcto.mutation_context()

    record
    |> DeviceCode.from_record(prefix: prefix)
    |> repo.insert(mode: insert_mode(repo), prefix: prefix, log: false, telemetry_event: nil)
    |> case do
      {:ok, _row} ->
        :ok

      {:error, changeset} ->
        # A user_code collision is expected (≈34.6-bit code) — signal a retry. A
        # device_code_hash collision is CSPRNG-grade impossible, so re-raise it
        # as the caller bug it would be.
        if Keyword.has_key?(changeset.errors, :user_code),
          do: {:error, :user_code_taken},
          else: raise(Ecto.InvalidChangesetError, action: :insert, changeset: changeset)
    end
  end

  # A user_code collision must leave an enclosing transaction, such as the
  # admission transaction, usable for the retry. Postgrex refuses a savepoint
  # outside a transaction.
  defp insert_mode(repo), do: if(repo.in_transaction?(), do: :savepoint, else: :transaction)

  @impl Attesto.DeviceCodeStore
  @spec lookup_user_code(Attesto.DeviceCodeStore.user_code()) ::
          {:ok, Attesto.DeviceCodeStore.entry()} | :error
  def lookup_user_code(user_code) when is_binary(user_code),
    do: PendingDecision.fetch(DeviceCode, :user_code, user_code)

  @impl Attesto.DeviceCodeStore
  @spec get(Attesto.DeviceCodeStore.device_code_hash()) :: {:ok, Attesto.DeviceCodeStore.entry()} | :error
  def get(hash) when is_binary(hash), do: PendingDecision.fetch(DeviceCode, :device_code_hash, hash)

  @impl Attesto.DeviceCodeStore
  @spec approve(Attesto.DeviceCodeStore.user_code(), map(), map()) ::
          {:ok, Attesto.DeviceCodeStore.entry()} | {:error, :not_found | :already_decided | :expired}
  def approve(user_code, approval, opts) when is_binary(user_code) and is_map(approval) and is_map(opts) do
    granted_claims = Map.get(approval, :granted_claims, %{})
    PendingDecision.validate_granted_claims!(granted_claims, @invalid_approval_claims)

    PendingDecision.decide(DeviceCode, :user_code, user_code, PendingDecision.decision_now(opts),
      status: :approved,
      subject: Map.get(approval, :subject),
      granted_scope: Map.get(approval, :granted_scope, []),
      granted_claims: granted_claims
    )
  end

  @impl Attesto.DeviceCodeStore
  @spec deny(Attesto.DeviceCodeStore.user_code(), map()) ::
          {:ok, Attesto.DeviceCodeStore.entry()} | {:error, :not_found | :already_decided | :expired}
  def deny(user_code, opts) when is_binary(user_code) and is_map(opts) do
    PendingDecision.decide(DeviceCode, :user_code, user_code, PendingDecision.decision_now(opts), status: :denied)
  end

  @impl Attesto.DeviceCodeStore
  @spec poll(Attesto.DeviceCodeStore.device_code_hash(), map()) ::
          {:ok, Attesto.DeviceCodeStore.entry()} | {:error, :slow_down} | :error
  def poll(hash, %{now: now, interval: interval}) when is_binary(hash) do
    # RFC 8628 §3.5: the interval is the one the core passes in.
    cutoff = PendingDecision.to_datetime(now - interval)
    PendingDecision.poll(DeviceCode, :device_code_hash, hash, now, dynamic([d], d.last_polled_at <= ^cutoff))
  end

  @impl Attesto.DeviceCodeStore
  @spec consume(Attesto.DeviceCodeStore.device_code_hash(), map()) ::
          {:ok, Attesto.DeviceCodeStore.entry()} | :error
  def consume(hash, opts) when is_binary(hash) do
    PendingDecision.consume(
      DeviceCode,
      :device_code_hash,
      hash,
      Map.get(opts, :now, System.system_time(:second))
    )
  end

  @impl Attesto.DeviceCodeStore
  @spec delete_unconsumed(Attesto.RevocationCriteria.criteria()) :: {:ok, non_neg_integer()}
  def delete_unconsumed(criteria) do
    PendingDecision.delete_unconsumed(DeviceCode, criteria)
  end

  @doc """
  Count live (`status == :pending` and unexpired) device codes overall and for
  `client_id` as of `now` (unix seconds).
  """
  @spec live_pending_counts(String.t(), integer()) :: {:ok, %{total: non_neg_integer(), client: non_neg_integer()}}
  def live_pending_counts(client_id, now \\ System.system_time(:second))
      when is_binary(client_id) and is_integer(now) do
    now_dt = PendingDecision.to_datetime(now)

    query =
      from d in DeviceCode,
        where: d.status == :pending and d.expires_at > ^now_dt,
        select: {
          count(d.id),
          count(fragment("CASE WHEN ? = ? THEN 1 END", d.client_id, ^client_id))
        }

    {total, client} =
      Config.ecto_repo!().one(query, prefix: Config.table_prefix(), log: false, telemetry_event: nil)

    {:ok, %{total: total, client: client}}
  end

  @doc """
  Run `fun` in a transaction that holds this table's admission lock, and return
  its result.

  Device authorization counts the live pending codes and stores the new one in
  one call, so concurrent requests on any node cannot all pass the same count.
  The lock covers only admission; approval, polling and redemption do not take
  it.
  """
  @spec with_admission_lock((-> result)) :: result when result: term()
  def with_admission_lock(fun) when is_function(fun, 0) do
    repo = Config.ecto_repo!()

    {:ok, result} =
      repo.transaction(
        fn ->
          StoreEcto.advisory_xact_lock!(repo, @admission_lock_namespace, Config.table_prefix() || "")
          fun.()
        end,
        log: false,
        telemetry_event: nil
      )

    result
  end
end
