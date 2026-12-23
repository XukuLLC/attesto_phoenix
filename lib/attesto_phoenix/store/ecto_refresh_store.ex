defmodule AttestoPhoenix.Store.EctoRefreshStore do
  @moduledoc """
  PostgreSQL implementation of `Attesto.RefreshStore`.

  Rotation is one family-serialized transaction. The transaction locks the
  family with a transaction-scoped advisory lock, locks the parent row, marks
  the parent consumed with its authenticated retry state, and inserts the
  successor before it commits. A blocked caller therefore sees either the
  complete committed winner or a complete reuse record; it can never observe
  a consumed parent before its successor exists.

  Positive retry state is authenticated-encrypted before the transaction. The
  encryption key must be stable across every node that can serve the family.
  Strict rotation stores only `%{retry_until: now, recoverable: false}` and
  does not use an encryption secret. Expired retry state is redacted by the
  sweeper once the retry deadline passes (leaving the encrypted successor
  recoverable only until the earlier of the retry deadline and the parent's
  own expiry), while the consumed parent row itself is retained until its own
  expiry (`expires_at`) so reuse detection stays active. Family revocation
  is also recorded in the separate `RefreshFamilyRevocation` table, whose
  tombstones are never swept.
  """

  @behaviour Attesto.RefreshStore

  import Ecto.Query

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.RefreshIssuerMigration
  alias AttestoPhoenix.RefreshSuccessorCipher
  alias AttestoPhoenix.Schema.RefreshFamilyRevocation
  alias AttestoPhoenix.Schema.RefreshToken
  alias AttestoPhoenix.Store.Ecto, as: StoreEcto
  alias AttestoPhoenix.Store.Sweeper

  @app :attesto_phoenix
  @advisory_lock_namespace 0x4154_5246
  @max_migration_family_rows 10_000
  # Inside a caller's transaction every family lock is held until that
  # transaction ends. PostgreSQL's shared lock table holds about
  # max_locks_per_transaction * max_connections entries for the whole server
  # (6,400 by default), so a larger revocation locks the tables instead.
  @max_transaction_family_locks 1_000
  @valid_deadline_sql "jsonb_typeof(?->'retry_until') = 'number' AND " <>
                        "(?->>'retry_until') ~ '^-{0,1}(0|[1-9][0-9]*)$' AND " <>
                        "(?->'retry_until') >= to_jsonb(0::numeric) AND " <>
                        "(?->'retry_until') <= to_jsonb(9223372036854775807::numeric)"
  @fallback_deadline_sql "CASE WHEN ? IS NOT NULL AND ? IS NOT NULL THEN " <>
                           "LEAST(" <>
                           "GREATEST(LEAST(floor(extract(epoch from ?)) + ?, 9223372036854775807::numeric), 0::numeric), " <>
                           "GREATEST(LEAST(floor(extract(epoch from ?)) - 1, 9223372036854775807::numeric), 0::numeric)) " <>
                           "ELSE GREATEST(?::numeric, 0::numeric) END"
  @parent_deadline_sql "GREATEST(LEAST(floor(extract(epoch from ?)) - 1, 9223372036854775807::numeric), 0::numeric)"
  # JSONB maps are untrusted persisted state. A v1 wrapper is recognized only
  # when its version, ciphertext type, and exact two-key set all match. The
  # caller wraps this predicate in COALESCE because JSON operators return NULL
  # for missing/null members, and malformed state must never disappear from a
  # three-valued SQL predicate.
  @legacy_wrapper_sql "jsonb_typeof(?) = 'object' AND " <>
                        "(? - 'v' - 'ciphertext') = '{}'::jsonb AND " <>
                        "jsonb_typeof(?->'v') = 'number' AND " <>
                        "?->>'v' = '1' AND " <>
                        "jsonb_typeof(?->'ciphertext') = 'string'"
  # Current wrappers carry an authenticated deadline and child binding. Keep
  # retention logic limited to this exact v2 envelope and its expected JSON
  # types; unknown keys or versions use the conservative malformed path.
  @modern_wrapper_sql "jsonb_typeof(?) = 'object' AND " <>
                        "(? - 'v' - 'ciphertext' - 'retry_until' - 'child_hash') = '{}'::jsonb AND " <>
                        "jsonb_typeof(?->'v') = 'number' AND " <>
                        "?->>'v' = '2' AND " <>
                        "jsonb_typeof(?->'ciphertext') = 'string' AND " <>
                        "jsonb_typeof(?->'retry_until') = 'number' AND " <>
                        "jsonb_typeof(?->'child_hash') = 'string'"
  @modern_valid_wrapper_sql "COALESCE((" <>
                              @modern_wrapper_sql <>
                              " AND (" <> @valid_deadline_sql <> ")), false)"
  @malformed_wrapper_sql "NOT COALESCE((" <>
                           @modern_wrapper_sql <> " AND (" <> @valid_deadline_sql <> ")), false)"
  @legacy_retention_sql "NOT COALESCE((" <>
                          @legacy_wrapper_sql <>
                          "), false) OR " <>
                          "? IS NULL OR ? IS NULL OR (" <>
                          @fallback_deadline_sql <> ") < ?::numeric"
  @tombstone_wrapper_sql "jsonb_typeof(?) = 'object' AND " <>
                           "(? - 'v' - 'retry_until' - 'recoverable') = '{}'::jsonb AND " <>
                           "jsonb_typeof(?->'v') = 'number' AND " <>
                           "?->>'v' = '1' AND " <>
                           "jsonb_typeof(?->'retry_until') = 'number' AND " <>
                           "jsonb_typeof(?->'recoverable') = 'boolean' AND " <>
                           "?->>'recoverable' = 'false' AND (" <> @valid_deadline_sql <> ")"
  @valid_tombstone_sql "NOT COALESCE((" <> @tombstone_wrapper_sql <> "), false)"
  @modern_redaction_sql "jsonb_build_object('v', 1, 'retry_until', CASE WHEN ?->'retry_until' < to_jsonb(" <>
                          @parent_deadline_sql <>
                          ") THEN ?->'retry_until' ELSE to_jsonb(" <>
                          @parent_deadline_sql <>
                          ") END, 'recoverable', false)"
  @redaction_sql "jsonb_build_object('v', 1, 'retry_until', " <>
                   @fallback_deadline_sql <> ", 'recoverable', false)"

  @type rotation_error ::
          :family_revoked
          | :retry_state_unavailable
          | :token_conflict
          | :family_integrity_error
          | :invalid_rotation
          | :expired

  @doc """
  Persists a new unconsumed refresh token.

  Family revocation and `(family_id, generation)`/token uniqueness are checked
  while holding the same family lock used by rotation and revocation.
  """
  @impl Attesto.RefreshStore
  @spec insert(Attesto.RefreshStore.entry()) :: :ok | {:error, :family_revoked | :conflict}
  def insert(%{} = record) do
    record = normalize_migration_insert!(record)
    validate_new_record!(record)
    prefix = table_prefix()
    repo = repo()
    Sweeper.check_running_for_store(repo, prefix)
    family_id = record.family_id

    result =
      repo.transaction(
        fn ->
          lock_family!(family_id)
          insert_locked(record, family_id, prefix)
        end,
        log: false,
        telemetry_event: nil
      )

    normalize_insert_result(result)
  end

  def insert(_record), do: invalid_record!()

  @doc """
  Strong primary read of a refresh record.

  Revoked families are intentionally hidden from the protocol layer. The
  query is always executed through the configured primary repo and carries the
  configured Ecto prefix explicitly.
  """
  @impl Attesto.RefreshStore
  @spec get(Attesto.RefreshStore.token_hash()) :: {:ok, Attesto.RefreshStore.entry()} | :error
  def get(token_hash) when is_binary(token_hash) do
    query =
      from(r in RefreshToken,
        left_join: revocation in RefreshFamilyRevocation,
        on: revocation.family_id == r.family_id,
        where: r.token_hash == ^token_hash and r.family_revoked == false,
        where: is_nil(revocation.family_id),
        select: r
      )

    case repo().one(query, prefix: table_prefix(), log: false, telemetry_event: nil) do
      %RefreshToken{} = row ->
        read_migrated_record(row, query)

      nil ->
        :error
    end
  end

  @doc """
  Atomically rotates `parent_hash` into `child`.

  The successor is protected before any database work. A positive successor
  requires the stable refresh-successor secret; failure to protect it returns
  `:retry_state_unavailable` without touching the database. Strict mode uses
  an exact non-secret tombstone and remains usable without that secret.
  """
  @impl Attesto.RefreshStore
  @spec rotate(
          Attesto.RefreshStore.token_hash(),
          Attesto.RefreshStore.entry(),
          map(),
          keyword()
        ) ::
          {:ok, Attesto.RefreshStore.entry(), Attesto.RefreshStore.entry()}
          | {:reuse, Attesto.RefreshStore.entry()}
          | {:error, rotation_error()}
          | :error
  def rotate(parent_hash, child, successor, opts \\ [])
      when is_binary(parent_hash) and is_map(child) and is_map(successor) and is_list(opts) do
    now = Keyword.get(opts, :now)

    with {:ok, now} <- valid_now(now),
         {:ok, child, successor} <- normalize_migration_rotation(child, successor),
         {:ok, protected} <- protect_successor(parent_hash, child, successor, now) do
      repo = repo()
      prefix = table_prefix()
      Sweeper.check_running_for_store(repo, prefix)
      result = rotate_transaction(parent_hash, child, successor, protected, now, repo, prefix)
      result
    else
      {:error, :retry_state_unavailable} -> {:error, :retry_state_unavailable}
      {:error, :invalid_rotation} -> {:error, :invalid_rotation}
    end
  end

  @doc """
  Run synchronous work under the rotation/revocation family lock. Nested
  calls use the caller's transaction. A rollback never returns a success.
  """
  @impl Attesto.RefreshStore
  @spec with_family_lock(String.t(), (-> term())) :: {:ok, term()} | {:error, term()}
  def with_family_lock(family_id, work) when is_binary(family_id) and is_function(work, 0) do
    repo().transaction(
      fn ->
        lock_family!(family_id)
        work.()
      end,
      log: false,
      telemetry_event: nil
    )
  end

  @doc """
  Administratively binds existing families to an operator-asserted single issuer.

  Requires `assert_single_issuer: true`. The default `dry_run: true` audits
  without changing rows; `dry_run: false` applies the binding. Each family is
  serialized with rotation and updated atomically, including authenticated
  retry bundles. Existing different bindings fail closed and are never replaced.
  Expiry, generation, revocation, and client-instance bindings are unchanged.
  Reads family identifiers in bounded batches (`batch_size: 100`, maximum 1,000).
  A failed family leaves that family untouched; previously committed families
  remain safely bound, so the operation can be repeated after resolving errors.

  The configured repo and schema prefix identify the complete trusted store
  whose provenance the operator asserts. This API does not establish historical
  client-instance keys for pre-upgrade attested families.
  """
  @spec backfill_issuer(String.t(), keyword()) :: {:ok, map()} | {:error, atom(), map()}
  def backfill_issuer(issuer, opts \\ []) do
    validate_migration_options!(issuer, opts)
    stats = %{families_scanned: 0, families_changed: 0, rows_changed: 0, families_skipped: 0}
    backfill_batches(issuer, opts, nil, stats)
  end

  @doc false
  @spec backfill_family_issuer(String.t(), String.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def backfill_family_issuer(family_id, issuer, opts) when is_binary(family_id) do
    validate_migration_options!(issuer, opts)

    result =
      repo().transaction(
        fn ->
          lock_family!(family_id)
          backfill_family_locked!(family_id, issuer, Keyword.get(opts, :dry_run, true))
        end,
        log: false,
        telemetry_event: nil
      )

    emit_migration_result(result, opts)
    result
  end

  @doc """
  Serializes family revocation with inserts and rotations, durably records the
  tombstone, and removes every row in the family.
  """
  @impl Attesto.RefreshStore
  @spec revoke_family(Attesto.RefreshStore.family_id()) :: :ok
  def revoke_family(family_id) when is_binary(family_id) do
    prefix = table_prefix()
    repo = repo()
    Sweeper.check_running_for_store(repo, prefix)

    case repo.transaction(
           fn ->
             lock_family!(family_id)

             revoke_rows!(family_id, prefix)

             :ok
           end,
           log: false,
           telemetry_event: nil
         ) do
      {:ok, :ok} ->
        :ok

      {:error, _reason} ->
        raise RuntimeError, "#{inspect(__MODULE__)} revoke_family/1 transaction failed"

      _invalid_return ->
        raise RuntimeError,
              "#{inspect(__MODULE__)} revoke_family/1 violated the repo transaction contract"
    end
  end

  @doc """
  Revokes every family that has a token whose grant matches `criteria`
  (`:subject`, `:client_id` and/or `:sid`, ANDed; see
  `Attesto.RevocationCriteria`) and returns `{:ok, count}` with the number of
  families revoked.

  The matching family ids are read first, then each is revoked through
  `revoke_family/1`: locked, tombstoned, and its rows removed. Called inside a
  caller's transaction, all of it commits or rolls back with that transaction.

  Inside a caller's transaction, more than 1,000 matching families are revoked
  together under an `EXCLUSIVE` lock on the revocation and refresh-token tables
  instead of one lock per family, which would exhaust PostgreSQL's shared lock
  table. Refresh-token issuance, rotation and revocation wait until that
  transaction ends, so commit it promptly. Reads are not blocked. Make it the
  first refresh-token write in that transaction: two transactions that have each
  written refresh tokens and then both ask for the table lock deadlock.

  The session identifier is matched inside the `claims` JSONB column under the
  criteria's `:sid_claim` key, not a dedicated column, so it needs no
  migration.

  Access tokens already issued from those families are not affected; a
  self-contained JWT access token stays valid until it expires unless the
  protected resource consults introspection or the revocation denylist.
  """
  @impl Attesto.RefreshStore
  @spec revoke_families(Attesto.RevocationCriteria.criteria()) :: {:ok, non_neg_integer()}
  def revoke_families(criteria) do
    criteria = Attesto.RevocationCriteria.new!(criteria)
    prefix = table_prefix()

    live_rows = from(r in RefreshToken, where: r.family_revoked == false, distinct: true, select: r.family_id)

    case StoreEcto.where_criteria(live_rows, criteria) do
      :none ->
        {:ok, 0}

      query ->
        repo = repo()
        family_ids = matching_family_ids(repo, query, prefix)

        if length(family_ids) > @max_transaction_family_locks and repo.in_transaction?(),
          do: revoke_under_table_lock(repo, query, prefix),
          else: revoke_each(family_ids)
    end
  end

  defp matching_family_ids(repo, query, prefix) do
    query |> repo.all(prefix: prefix, log: false, telemetry_event: nil) |> Enum.sort()
  end

  defp revoke_each(family_ids) do
    Enum.each(family_ids, &revoke_family/1)
    {:ok, length(family_ids)}
  end

  # EXCLUSIVE conflicts with the row locks and writes every rotation, insert and
  # revocation takes, including those of a node that predates this path, and is
  # one lock-table entry per table. The token table comes first, as in every
  # other path: LOCK TABLE takes the tables one at a time, so the opposite order
  # deadlocks with a transaction that has locked token rows and is about to
  # write a revocation. The families are read again under the lock:
  # a concurrent revocation may have removed some, and a concurrent grant may
  # have committed another.
  defp revoke_under_table_lock(repo, query, prefix) do
    Sweeper.check_running_for_store(repo, prefix)
    opts = [prefix: prefix, log: false, telemetry_event: nil]
    tables = Enum.map_join([RefreshToken, RefreshFamilyRevocation], ", ", &StoreEcto.quoted_table(&1, prefix))
    repo.query!("LOCK TABLE #{tables} IN EXCLUSIVE MODE", [], log: false, telemetry_event: nil)

    family_ids = matching_family_ids(repo, query, prefix)
    revoked_at = DateTime.utc_now() |> DateTime.truncate(:second)
    rows = from(r in RefreshToken, where: r.family_id in ^family_ids)

    tombstones =
      from(r in rows, distinct: true, select: %{family_id: r.family_id, revoked_at: type(^revoked_at, :utc_datetime)})

    repo.insert_all(RefreshFamilyRevocation, tombstones, [on_conflict: :nothing, conflict_target: [:family_id]] ++ opts)
    repo.delete_all(rows, opts)
    {:ok, length(family_ids)}
  end

  @doc false
  @spec redact_expired_successors(module(), DateTime.t(), keyword()) :: non_neg_integer()
  def redact_expired_successors(repo, %DateTime{} = now, opts \\ []) when is_atom(repo) and is_list(opts) do
    prefix = Keyword.get(opts, :prefix)
    grace = Keyword.get(opts, :legacy_grace_seconds, 0)

    if not (is_integer(grace) and grace >= 0) do
      raise ArgumentError, ":legacy_grace_seconds must be a non-negative integer"
    end

    now_unix = DateTime.to_unix(now, :second)

    # JSONB numbers are arbitrary precision and may be decimal or exponent
    # notation. Never cast a value read from JSONB to bigint: an adversarial
    # value can overflow before a predicate has a chance to reject it. The
    # text check admits only canonical integer syntax, while the JSONB numeric
    # comparisons enforce the range needed by the store contract.
    modern =
      from(r in RefreshToken,
        where: not is_nil(r.successor),
        where:
          fragment(
            @modern_valid_wrapper_sql,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor
          ),
        where:
          fragment("(?->'retry_until') < to_jsonb(?::numeric)", r.successor, ^now_unix) or
            r.expires_at <= ^now,
        update: [
          set: [
            successor:
              fragment(
                @modern_redaction_sql,
                r.successor,
                r.expires_at,
                r.successor,
                r.expires_at
              )
          ]
        ]
      )

    # Every other wrapper is malformed or legacy-undated. Redact it as well,
    # so bad state cannot retain credential-equivalent ciphertext forever.
    # Where timestamps are usable, preserve the v1 stopped-cutover deadline
    # calculation; otherwise use the already safe sweep instant.
    malformed =
      from(r in RefreshToken,
        where: not is_nil(r.successor),
        where:
          fragment(
            @malformed_wrapper_sql,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor
          ),
        where:
          fragment(
            @valid_tombstone_sql,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor
          ),
        where:
          fragment(
            @legacy_retention_sql,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.successor,
            r.consumed_at,
            r.expires_at,
            r.consumed_at,
            r.expires_at,
            r.consumed_at,
            ^grace,
            r.expires_at,
            ^now_unix,
            ^now_unix
          ),
        update: [
          set: [
            successor:
              fragment(
                @redaction_sql,
                r.consumed_at,
                r.expires_at,
                r.consumed_at,
                ^grace,
                r.expires_at,
                ^now_unix
              )
          ]
        ]
      )

    # Redaction only rewrites a retry state whose deadline has passed, so it
    # takes row locks and no family lock. A locked row belongs to a rotation or
    # revocation in progress; it is left for the next pass. A row redacted by
    # the first statement no longer matches the second.
    redact(repo, modern, prefix) + redact(repo, malformed, prefix)
  end

  defp redact(repo, query, prefix) do
    {count, _} =
      query
      |> StoreEcto.skip_locked(:id)
      |> repo.update_all([], prefix: prefix, log: false, telemetry_event: nil)

    count
  end

  defp rotate_transaction(parent_hash, child, successor, protected, now, repo, prefix) do
    repo.transaction(
      fn ->
        parent_query =
          from(r in RefreshToken,
            where: r.token_hash == ^parent_hash,
            select: r
          )

        case repo.one(parent_query, prefix: prefix, log: false, telemetry_event: nil) do
          nil ->
            repo.rollback(:not_found)

          %RefreshToken{family_id: family_id} ->
            # Discover the family from persisted state before taking the family
            # lock. Locking a caller-provided child family first lets malformed
            # input create lock-order inversions with a concurrent rotation or
            # revocation of the real parent family.
            lock_family!(family_id)
            migrate_locked_family!(family_id)

            locked_parent_query =
              from(r in RefreshToken,
                where: r.token_hash == ^parent_hash,
                lock: "FOR UPDATE",
                select: r
              )

            rotate_loaded_parent_or_revoke(
              repo.one(locked_parent_query, prefix: prefix, log: false, telemetry_event: nil),
              family_id,
              parent_hash,
              child,
              successor,
              protected,
              now,
              prefix
            )
        end
      end,
      log: false,
      telemetry_event: nil
    )
    |> unwrap_transaction()
  end

  defp rotate_loaded_parent_or_revoke(nil, family_id, parent_hash, child, successor, protected, now, prefix) do
    if family_revoked?(family_id, prefix) do
      repo().rollback(:family_revoked)
    else
      rotate_loaded_parent(nil, parent_hash, child, successor, protected, now, prefix)
    end
  end

  defp rotate_loaded_parent_or_revoke(
         %RefreshToken{} = row,
         _family_id,
         parent_hash,
         child,
         successor,
         protected,
         now,
         prefix
       ) do
    if family_revoked?(row.family_id, prefix) do
      repo().rollback(:family_revoked)
    else
      rotate_loaded_parent(row, parent_hash, child, successor, protected, now, prefix)
    end
  end

  defp rotate_loaded_parent(nil, _parent_hash, _child, _successor, _protected, _now, _prefix) do
    repo().rollback(:not_found)
  end

  defp rotate_loaded_parent(
         %RefreshToken{family_revoked: true},
         _parent_hash,
         _child,
         _successor,
         _protected,
         _now,
         _prefix
       ) do
    repo().rollback(:family_revoked)
  end

  defp rotate_loaded_parent(
         %RefreshToken{consumed: true} = row,
         _parent_hash,
         _child,
         _successor,
         _protected,
         _now,
         prefix
       ) do
    record = to_store_record(row)

    if valid_recovered_successor?(row, record.successor, prefix) do
      {:reuse, record}
    else
      # A retry token is credential-equivalent state. Never return it unless
      # the persisted child still proves the same family, generation, parent,
      # token hash, and context relation used by strong reads. Treat a broken
      # lineage as family compromise/corruption and make the failure sticky.
      revoke_rows!(row.family_id, prefix)
      {:error, :family_integrity_error}
    end
  end

  defp rotate_loaded_parent(%RefreshToken{} = row, parent_hash, child, successor, protected, now, prefix) do
    case validate_rotation(row, parent_hash, child, successor, now, prefix) do
      :ok ->
        commit_rotation(row, child, protected, now, prefix)

      {:error, :family_integrity_error} ->
        revoke_rows!(row.family_id, prefix)
        {:error, :family_integrity_error}

      {:error, reason} ->
        repo().rollback(reason)
    end
  end

  defp insert_locked(record, family_id, prefix) do
    cond do
      family_revoked?(family_id, prefix) ->
        repo().rollback(:family_revoked)

      generation_taken?(family_id, Map.get(record, :generation, 0), prefix) ->
        repo().rollback(:conflict)

      true ->
        insert_record(record, prefix)
    end
  end

  defp validate_new_record!(record) do
    if RefreshToken.valid_store_record?(record) and
         Map.get(record, :consumed) == false and
         is_nil(Map.get(record, :consumed_at)) and
         is_nil(Map.get(record, :successor)) do
      :ok
    else
      invalid_record!()
    end
  end

  defp invalid_record!, do: raise(ArgumentError, "refresh token record violates the canonical store contract")

  defp insert_record(record, prefix) do
    changeset =
      %RefreshToken{}
      |> RefreshToken.insert_changeset(RefreshToken.from_store_record(record, prefix: prefix))

    case repo().insert(changeset, prefix: prefix, log: false, telemetry_event: nil) do
      {:ok, _row} -> :ok
      {:error, changeset} -> repo().rollback(insert_error(changeset))
    end
  end

  defp normalize_insert_result({:ok, :ok}), do: :ok
  defp normalize_insert_result({:error, :family_revoked}), do: {:error, :family_revoked}
  defp normalize_insert_result({:error, :conflict}), do: {:error, :conflict}
  defp normalize_insert_result({:error, _reason}), do: {:error, :conflict}

  defp commit_rotation(row, child, protected, now, prefix) do
    parent_changeset =
      row
      |> RefreshToken.claim_changeset(DateTime.from_unix!(now, :second))
      |> Ecto.Changeset.change(successor: protected)

    # The successor wrapper contains credential-equivalent encrypted state.
    # Ecto logs bound parameters at debug level unless told otherwise, so this
    # write must never enter the host's query log.
    with {:ok, committed_parent} <-
           repo().update(parent_changeset, prefix: prefix, log: false, telemetry_event: nil),
         {:ok, committed_child} <- insert_child(child, row.token_hash, prefix) do
      {:ok, to_store_record(committed_parent), to_store_record(committed_child)}
    else
      {:error, changeset} -> repo().rollback(insert_error(changeset))
    end
  end

  defp insert_child(child, parent_hash, prefix) do
    changeset =
      %RefreshToken{}
      |> RefreshToken.insert_changeset(RefreshToken.from_store_record(child, parent_hash: parent_hash))

    repo().insert(changeset, prefix: prefix, log: false, telemetry_event: nil)
  end

  defp validate_rotation(row, parent_hash, child, successor, now, prefix) do
    with :ok <- validate_parent(row, parent_hash),
         :ok <- validate_child_record(child),
         :ok <- validate_child(row, child, parent_hash),
         :ok <- validate_expiry(row, child, now),
         :ok <- validate_generation(row, child, prefix),
         :ok <- validate_token_hash(child, prefix) do
      validate_successor(successor, child, now)
    end
  end

  defp validate_child_record(child) do
    if RefreshToken.valid_store_record?(child) and
         Map.get(child, :consumed) == false and
         is_nil(Map.get(child, :consumed_at)) and
         is_nil(Map.get(child, :successor)) do
      :ok
    else
      {:error, :invalid_rotation}
    end
  end

  defp validate_parent(%RefreshToken{token_hash: token_hash}, token_hash), do: :ok
  defp validate_parent(_row, _parent_hash), do: {:error, :invalid_rotation}

  defp validate_child(row, child, parent_hash) do
    token_hash = Map.get(child, :token_hash)
    family_id = Map.get(child, :family_id)
    generation = Map.get(child, :generation)

    cond do
      not is_binary(token_hash) or token_hash == parent_hash ->
        {:error, :invalid_rotation}

      family_id != row.family_id ->
        {:error, :invalid_rotation}

      generation != row.generation + 1 ->
        {:error, :invalid_rotation}

      not child_unconsumed?(child) ->
        {:error, :invalid_rotation}

      not child_family_bindings_match?(row, child) ->
        {:error, :invalid_rotation}

      true ->
        :ok
    end
  end

  defp child_unconsumed?(child) do
    Map.get(child, :consumed) == false and is_nil(Map.get(child, :consumed_at))
  end

  # RFC 6749 §6 / RFC 8707 §2.2: a rotated refresh token keeps exactly the
  # presented token's scope and resource set; a narrower refresh request
  # narrows only the access token minted for it.
  defp child_family_bindings_match?(row, child) do
    child_family_deadline(child) == stored_family_deadline(row) and
      child_attestation_binding(child) == stored_attestation_binding(row) and
      child_issuer_binding(child) == RefreshIssuerMigration.issuer_binding(row.claims) and
      child_grant_sets(child) == {row.scope, row.resource}
  end

  defp child_grant_sets(%{data: %{scope: scope, resource: resource}}), do: {scope, resource}
  defp child_grant_sets(_child), do: :invalid

  defp validate_expiry(row, child, now) do
    child_expires_at = Map.get(child, :expires_at)

    cond do
      not is_integer(child_expires_at) or child_expires_at <= now -> {:error, :invalid_rotation}
      not is_nil(row.family_expires_at) and child_expires_at > row.family_expires_at -> {:error, :invalid_rotation}
      DateTime.to_unix(row.expires_at, :second) <= now -> {:error, :expired}
      true -> :ok
    end
  end

  defp validate_generation(row, child, prefix) do
    if generation_taken?(row.family_id, Map.get(child, :generation), prefix),
      do: {:error, :family_integrity_error},
      else: :ok
  end

  defp stored_family_deadline(%RefreshToken{family_expires_at: nil}), do: :error
  defp stored_family_deadline(%RefreshToken{family_expires_at: deadline}), do: {:ok, deadline}

  defp child_family_deadline(%{data: data}) when is_map(data), do: Map.fetch(data, :family_expires_at)
  defp child_family_deadline(_child), do: :invalid

  defp stored_attestation_binding(%RefreshToken{attestation_jkt: nil}), do: :error
  defp stored_attestation_binding(%RefreshToken{attestation_jkt: thumbprint}), do: {:ok, thumbprint}
  defp child_attestation_binding(%{data: data}) when is_map(data), do: Map.fetch(data, :attestation_jkt)
  defp child_attestation_binding(_child), do: :invalid

  defp child_issuer_binding(%{data: %{claims: claims}}), do: RefreshIssuerMigration.issuer_binding(claims)
  defp child_issuer_binding(_child), do: :invalid

  defp validate_token_hash(child, prefix) do
    if token_hash_taken?(Map.get(child, :token_hash), prefix),
      do: {:error, :token_conflict},
      else: :ok
  end

  defp validate_successor(successor, child, now) do
    if valid_positive_successor?(successor, child, now) or valid_strict_successor?(successor, now),
      do: :ok,
      else: {:error, :invalid_rotation}
  end

  defp valid_positive_successor?(
         %{token: token, generation: generation, context: context, retry_until: retry_until} = successor,
         child,
         now
       )
       when is_binary(token) and token != "" and is_integer(generation) and
              (is_map(context) and is_integer(retry_until)) do
    child_family_id = Map.get(child, :family_id)
    child_generation = Map.get(child, :generation)
    child_expires_at = Map.get(child, :expires_at)

    valid_successor_contexts?(child, context) and
      valid_child_identity?(child, token, child_family_id, child_generation, child_expires_at) and
      valid_successor_payload?(child, token, generation, context) and
      valid_successor_deadline?(retry_until, child_expires_at, now) and
      exact_positive_successor_keys?(successor)
  end

  defp valid_positive_successor?(_successor, _child, _now), do: false

  defp valid_child_identity?(child, token, family_id, generation, expires_at) do
    is_binary(family_id) and is_integer(generation) and is_integer(expires_at) and
      Attesto.SecureCompare.equal?(token_hash(token), Map.get(child, :token_hash))
  end

  defp valid_successor_contexts?(child, context) do
    RefreshToken.valid_context?(Map.get(child, :data)) and RefreshToken.valid_context?(context)
  end

  defp valid_successor_payload?(child, token, generation, context) do
    generation == Map.get(child, :generation) and context == Map.get(child, :data) and token != ""
  end

  defp valid_successor_deadline?(retry_until, expires_at, now) do
    retry_until >= now and retry_until < expires_at
  end

  defp exact_positive_successor_keys?(successor) do
    Map.keys(successor) |> Enum.sort() == [:context, :generation, :retry_until, :token]
  end

  defp valid_strict_successor?(%{retry_until: retry_until, recoverable: false} = successor, now)
       when is_integer(retry_until), do: retry_until == now and map_size(successor) == 2

  defp valid_strict_successor?(_successor, _now), do: false

  defp protect_successor(parent_hash, child, successor, now) do
    cond do
      valid_strict_successor?(successor, now) ->
        {:ok, %{"v" => 1, "retry_until" => now, "recoverable" => false}}

      valid_positive_successor?(successor, child, now) ->
        aad =
          RefreshSuccessorCipher.binding_aad(
            parent_hash,
            child.family_id,
            child.generation - 1,
            child.token_hash,
            successor.retry_until
          )

        case RefreshSuccessorCipher.encrypt(successor, aad) do
          {:ok, ciphertext} ->
            {:ok,
             %{
               "v" => 2,
               "ciphertext" => ciphertext,
               "retry_until" => successor.retry_until,
               "child_hash" => child.token_hash
             }}

          :error ->
            {:error, :retry_state_unavailable}
        end

      true ->
        {:error, :invalid_rotation}
    end
  end

  defp unwrap_transaction({:ok, result}), do: result
  defp unwrap_transaction({:error, :not_found}), do: :error

  defp unwrap_transaction({:error, reason})
       when reason in [:issuer_mismatch, :invalid_record, :invalid_retry_state, :family_capacity],
       do: {:error, :invalid_rotation}

  defp unwrap_transaction({:error, reason})
       when reason in [
              :family_revoked,
              :retry_state_unavailable,
              :token_conflict,
              :family_integrity_error,
              :invalid_rotation,
              :expired
            ], do: {:error, reason}

  defp valid_now(now) when is_integer(now) and now >= 0, do: {:ok, now}
  defp valid_now(_), do: {:error, :invalid_rotation}

  defp family_revoked?(family_id, prefix) do
    repo().exists?(
      from(r in RefreshFamilyRevocation, where: r.family_id == ^family_id),
      prefix: prefix,
      log: false,
      telemetry_event: nil
    ) or
      repo().exists?(
        from(r in RefreshToken, where: r.family_id == ^family_id and r.family_revoked == true),
        prefix: prefix,
        log: false,
        telemetry_event: nil
      )
  end

  defp generation_taken?(family_id, generation, prefix) when is_binary(family_id) and is_integer(generation) do
    repo().exists?(
      from(r in RefreshToken, where: r.family_id == ^family_id and r.generation == ^generation),
      prefix: prefix,
      log: false,
      telemetry_event: nil
    )
  end

  defp generation_taken?(_family_id, _generation, _prefix), do: true

  defp token_hash_taken?(hash, prefix) do
    repo().exists?(
      from(r in RefreshToken, where: r.token_hash == ^hash),
      prefix: prefix,
      log: false,
      telemetry_event: nil
    )
  end

  # Locks the token rows before writing the revocation. A rotation that revokes
  # its family already holds its parent row, and revoke_under_table_lock/3 takes
  # the tables in the same order.
  defp revoke_rows!(family_id, prefix) do
    repo().all(
      from(r in RefreshToken,
        where: r.family_id == ^family_id,
        order_by: [asc: r.id],
        lock: "FOR UPDATE",
        select: r.id
      ),
      prefix: prefix,
      log: false,
      telemetry_event: nil
    )

    mark_family_revoked!(family_id, prefix)

    repo().delete_all(
      from(r in RefreshToken, where: r.family_id == ^family_id),
      prefix: prefix,
      log: false,
      telemetry_event: nil
    )

    :ok
  end

  defp mark_family_revoked!(family_id, prefix) do
    revoked_at = DateTime.utc_now() |> DateTime.truncate(:second)

    case repo().insert(
           %RefreshFamilyRevocation{family_id: family_id, revoked_at: revoked_at},
           on_conflict: :nothing,
           conflict_target: [:family_id],
           prefix: prefix,
           log: false,
           telemetry_event: nil
         ) do
      {:ok, _row} ->
        :ok

      {:error, _changeset} ->
        raise RuntimeError, "#{inspect(__MODULE__)} could not persist refresh-family revocation"
    end
  end

  defp insert_error(%Ecto.Changeset{} = changeset) do
    if Enum.any?(changeset.errors, fn {field, {_message, opts}} ->
         field in [:token_hash, :family_id, :generation] and opts[:constraint] == :unique
       end) do
      :token_conflict
    else
      :invalid_rotation
    end
  end

  defp insert_error(_), do: :invalid_rotation

  defp lock_family!(family_id), do: StoreEcto.advisory_xact_lock!(repo(), @advisory_lock_namespace, family_id)

  defp token_hash(token), do: Attesto.Secret.hash(token)

  # A v1 successor wrapper did not persist its retry deadline. Resolve the
  # configured grace once per read and let the schema derive a deadline from
  # the row's consumed_at/expiry timestamps. Request-local config wins so
  # tenant-specific settings cannot bleed into another request.
  defp to_store_record(%RefreshToken{} = row) do
    RefreshToken.to_store_record(row, legacy_grace_seconds: refresh_rotation_grace_seconds())
  end

  # v2 carries the child hash in its authenticated wrapper. Legacy v1
  # ciphertext predates that binding, so establish the missing family,
  # generation, token-hash, and context relation from durable lineage before
  # exposing its decrypted token. A 2.x child has no parent_hash, so the
  # legacy path accepts that exact child while still rejecting copied state
  # from another family or a current child with a different lineage marker.
  defp valid_recovered_successor?(_row, nil, _prefix), do: true

  defp valid_recovered_successor?(_row, %{recoverable: false}, _prefix), do: true

  defp valid_recovered_successor?(
         %RefreshToken{token_hash: parent_hash, family_id: family_id, generation: parent_generation} = row,
         %{token: token, generation: generation, context: context},
         prefix
       )
       when is_binary(token) and is_integer(parent_generation) and is_integer(generation) and
              generation == parent_generation + 1 and is_map(context) do
    child_hash = token_hash(token)

    child_query =
      from(child in RefreshToken,
        where:
          child.token_hash == ^child_hash and child.family_id == ^family_id and
            child.generation == ^generation,
        select: child
      )

    child = repo().one(child_query, prefix: prefix, log: false, telemetry_event: nil)
    valid_recovered_child?(row, child, parent_hash, generation, context)
  end

  defp valid_recovered_successor?(_row, _successor, _prefix), do: false

  defp valid_recovered_child?(_row, nil, _parent_hash, _generation, _context), do: false

  defp valid_recovered_child?(row, %RefreshToken{} = child, parent_hash, generation, context) do
    recovered_child_lineage_matches?(row, child, parent_hash) and
      recovered_child_matches?(child, generation, context)
  end

  defp recovered_child_lineage_matches?(row, child, parent_hash) do
    child.parent_hash == parent_hash or
      (legacy_v1_wrapper?(row.successor) and is_nil(child.parent_hash))
  end

  defp legacy_v1_wrapper?(%{"v" => 1, "ciphertext" => ciphertext} = wrapper) when is_binary(ciphertext),
    do: Map.keys(wrapper) |> Enum.sort() == ["ciphertext", "v"]

  defp legacy_v1_wrapper?(%{v: 1, ciphertext: ciphertext} = wrapper) when is_binary(ciphertext),
    do: Map.keys(wrapper) |> Enum.sort() == [:ciphertext, :v]

  defp legacy_v1_wrapper?(_wrapper), do: false

  defp recovered_child_matches?(%RefreshToken{} = child, generation, context) do
    child_record = to_store_record(child)
    child_record.generation == generation and child_record.data == context
  rescue
    ArgumentError -> false
  end

  defp refresh_rotation_grace_seconds do
    case Config.request_config() do
      %Config{refresh_token_rotation_grace_seconds: grace} ->
        grace

      nil ->
        case Application.get_env(@app, :otp_app) do
          otp_app when is_atom(otp_app) and not is_nil(otp_app) ->
            Config.from_otp_app(otp_app).refresh_token_rotation_grace_seconds

          _other ->
            0
        end
    end
  end

  defp read_migrated_record(row, query) do
    case migration_issuer() do
      nil ->
        read_record(row)

      issuer ->
        read_after_migration(row.family_id, query, issuer)
    end
  end

  defp read_after_migration(family_id, query, issuer) do
    opts = [assert_single_issuer: true, dry_run: false, source: :configured_single_issuer]

    case backfill_family_issuer(family_id, issuer, opts) do
      {:ok, _counts} -> reload_record(query)
      {:error, _reason} -> :error
    end
  end

  defp reload_record(query) do
    case repo().one(query, prefix: table_prefix(), log: false, telemetry_event: nil) do
      nil -> :error
      migrated -> read_record(migrated)
    end
  end

  defp read_record(row) do
    record = to_store_record(row)

    if valid_recovered_successor?(row, record.successor, table_prefix()),
      do: {:ok, record},
      else: {:ok, %{record | successor: nil}}
  end

  defp normalize_migration_insert!(record) do
    case migration_issuer() do
      nil ->
        record

      issuer ->
        bind_migration_insert!(record, issuer)
    end
  end

  defp bind_migration_insert!(record, issuer) do
    case RefreshIssuerMigration.bind_record(record, issuer) do
      {:ok, bound} -> bound
      {:error, _reason} -> invalid_record!()
    end
  end

  defp normalize_migration_rotation(child, successor) do
    case migration_issuer() do
      nil ->
        {:ok, child, successor}

      issuer ->
        with {:ok, bound_child} <- RefreshIssuerMigration.bind_record(child, issuer),
             {:ok, bound_successor} <- RefreshIssuerMigration.bind_successor(successor, issuer) do
          {:ok, bound_child, bound_successor}
        else
          {:error, _reason} -> {:error, :invalid_rotation}
        end
    end
  end

  defp migrate_locked_family!(family_id) do
    case migration_issuer() do
      nil -> :ok
      issuer -> backfill_family_locked!(family_id, issuer, false)
    end
  end

  defp migration_issuer do
    case migration_config() do
      %Config{} = config ->
        if Config.bind_unbound_refresh_families(config) == :configured_issuer, do: config.issuer

      nil ->
        nil
    end
  end

  defp migration_config do
    case Config.request_config() do
      %Config{} = config ->
        config

      nil ->
        host_migration_config()
    end
  end

  defp host_migration_config do
    case Application.get_env(@app, :otp_app) do
      app when is_atom(app) and not is_nil(app) -> Config.from_otp_app(app)
      _other -> nil
    end
  end

  defp validate_migration_options!(issuer, opts) do
    RefreshIssuerMigration.validate_issuer!(issuer)

    if Keyword.get(opts, :assert_single_issuer) != true do
      raise ArgumentError, "refresh issuer migration requires assert_single_issuer: true"
    end

    if !is_boolean(Keyword.get(opts, :dry_run, true)) do
      raise ArgumentError, ":dry_run must be a boolean"
    end

    batch_size = Keyword.get(opts, :batch_size, 100)

    if !(is_integer(batch_size) and batch_size in 1..1000) do
      raise ArgumentError, ":batch_size must be an integer between 1 and 1000"
    end
  end

  defp backfill_batches(issuer, opts, cursor, stats) do
    families = migration_batch(cursor, Keyword.get(opts, :batch_size, 100))

    case backfill_batch(families, issuer, opts, stats) do
      {:ok, stats} when families == [] -> {:ok, stats}
      {:ok, stats} -> backfill_batches(issuer, opts, List.last(families), stats)
      error -> error
    end
  end

  defp migration_batch(cursor, batch_size) do
    query =
      from(r in RefreshToken, distinct: r.family_id, order_by: r.family_id, select: r.family_id, limit: ^batch_size)

    query = if is_nil(cursor), do: query, else: where(query, [r], r.family_id > ^cursor)
    repo().all(query, prefix: table_prefix(), log: false, telemetry_event: nil)
  end

  defp backfill_batch(families, issuer, opts, stats) do
    Enum.reduce_while(families, {:ok, stats}, fn family, {:ok, counts} ->
      case backfill_family_issuer(family, issuer, opts) do
        {:ok, result} -> {:cont, {:ok, add_migration_counts(counts, result)}}
        {:error, reason} -> {:halt, {:error, reason, counts}}
      end
    end)
  end

  defp add_migration_counts(stats, result) do
    %{
      stats
      | families_scanned: stats.families_scanned + 1,
        families_changed: stats.families_changed + if(result.rows_changed > 0, do: 1, else: 0),
        rows_changed: stats.rows_changed + result.rows_changed,
        families_skipped: stats.families_skipped + if(result.skipped, do: 1, else: 0)
    }
  end

  defp backfill_family_locked!(family_id, issuer, dry_run) do
    if family_revoked?(family_id, table_prefix()) do
      %{rows_changed: 0, skipped: true}
    else
      prepare_migration_updates!(family_id, issuer)
      |> apply_migration_updates(dry_run)
    end
  end

  defp prepare_migration_updates!(family_id, issuer) do
    query =
      from(r in RefreshToken,
        where: r.family_id == ^family_id,
        order_by: r.generation,
        lock: "FOR UPDATE",
        limit: ^(@max_migration_family_rows + 1)
      )

    rows = repo().all(query, prefix: table_prefix(), log: false, telemetry_event: nil)

    if length(rows) > @max_migration_family_rows, do: repo().rollback(:family_capacity)

    case RefreshIssuerMigration.prepare_rows(rows, issuer, refresh_rotation_grace_seconds()) do
      {:ok, updates} -> updates
      {:error, reason} -> repo().rollback(reason)
    end
  end

  defp apply_migration_updates(updates, dry_run) do
    changed =
      Enum.reject(updates, fn {row, attrs} -> row.claims == attrs.claims and row.successor == attrs.successor end)

    if !dry_run, do: Enum.each(changed, &write_migration_update!/1)
    %{rows_changed: length(changed), skipped: false}
  end

  defp write_migration_update!({row, attrs}) do
    row
    |> Ecto.Changeset.change(attrs)
    |> repo().update!(prefix: table_prefix(), log: false, telemetry_event: nil)
  end

  defp emit_migration_result({:ok, %{rows_changed: count}}, opts) when count > 0 do
    outcome = if Keyword.get(opts, :dry_run, true), do: :audited, else: :bound

    reason =
      if opts[:source] == :configured_single_issuer, do: :configured_single_issuer, else: :administrative_single_issuer

    emit_migration_count(count, outcome, reason)
  end

  defp emit_migration_result({:error, reason}, _opts) do
    reason =
      if reason in [:issuer_mismatch, :invalid_record, :invalid_retry_state, :family_capacity],
        do: reason,
        else: :transaction_failed

    emit_migration_count(1, :rejected, reason)
  end

  defp emit_migration_result(_unchanged, _opts), do: :ok

  defp emit_migration_count(count, outcome, reason) do
    :telemetry.execute([:attesto_phoenix, :refresh_token, :issuer_migration], %{count: count}, %{
      outcome: outcome,
      reason: reason
    })
  catch
    _kind, _failure -> :ok
  end

  defp table_prefix, do: Config.table_prefix()

  defp repo do
    Config.ecto_repo!(
      "#{inspect(__MODULE__)} requires an Ecto.Repo configured as " <>
        "config #{inspect(@app)}, repo: MyApp.Repo"
    )
  end
end
