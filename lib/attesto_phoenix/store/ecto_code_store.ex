defmodule AttestoPhoenix.Store.EctoCodeStore do
  @moduledoc """
  PostgreSQL implementation of the required `Attesto.CodeStore` contract.

  Immutable grant bindings survive the explicit live, claimed and redeemed
  states. Conditional updates implement claim, replay flagging and finish.
  Finish returns one concurrent revocation flag in its UPDATE RETURNING; protocol decisions
  and refresh-family revocation belong to `Attesto.AuthorizationCode`.

  Every query suppresses application SQL logging and repository telemetry,
  including binding reads, because rows contain code hashes and private claims.
  Database-server logging remains the host's responsibility. Repository and
  prefix resolution follow the request-local `AttestoPhoenix.Config`.

  Upgrade existing databases with the migration generator's
  `--upgrade 4.19` and `--upgrade 6.2` milestones before rolling nodes.
  The previous release continues to read and write the same lifecycle columns.

  Access tokens minted after redemption, at refresh or by token exchange, are
  linked to their refresh family in `attesto_access_token_links`
  (`record_family_access_token/3`, `record_derived_access_token/3`). Revoking
  the family after code reuse stamps the redeemed code's row, and
  `access_token_revoked?/1` reports a linked token revoked when its family's
  code row is.
  """
  @behaviour Attesto.CodeStore

  import Ecto.Query, only: [from: 2]

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Schema.AccessTokenLink
  alias AttestoPhoenix.Schema.Authorization
  alias AttestoPhoenix.Store.Ecto, as: StoreEcto

  @claims_query_opts [log: false, telemetry_event: nil]

  @impl Attesto.CodeStore
  @spec put(Attesto.CodeStore.entry()) :: :ok
  def put(%{code_hash: code_hash, data: data, expires_at: expires_at} = record)
      when is_binary(code_hash) and is_map(data) and is_integer(expires_at) do
    {repo, prefix} = StoreEcto.mutation_context()

    record
    |> Authorization.from_record(prefix: prefix)
    |> repo.insert([prefix: prefix] ++ @claims_query_opts)
    |> case do
      {:ok, _row} -> :ok
      {:error, %Ecto.Changeset{} = changeset} -> raise_sanitized_insert_error(changeset)
    end
  end

  @impl Attesto.CodeStore
  def read(hash) do
    case repo().one(
           from(a in Authorization, where: a.code_hash == ^hash),
           [prefix: Config.table_prefix()] ++ @claims_query_opts
         ) do
      nil -> :error
      row -> {:ok, Authorization.to_state_record(row)}
    end
  end

  @impl Attesto.CodeStore
  def claim(hash) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    transition(hash, :live, consumed_at: now, replay_retain_until: DateTime.add(now, 300, :second))
  end

  @impl Attesto.CodeStore
  def flag_replay(hash) do
    transition(hash, :claimed, access_token_revoked_at: DateTime.utc_now() |> DateTime.truncate(:second))
  end

  defp transition(hash, state, updates) do
    {repo, prefix} = StoreEcto.mutation_context()
    query = from a in Authorization, where: a.code_hash == ^hash

    query =
      case state do
        :live -> from a in query, where: is_nil(a.consumed_at)
        :claimed -> from a in query, where: not is_nil(a.consumed_at) and a.consumed_success == false
      end

    case repo.update_all(preserve_legacy_values(query, updates), [], [prefix: prefix] ++ @claims_query_opts) do
      {1, _} -> :ok
      {0, _} -> :error
    end
  end

  @impl Attesto.CodeStore
  def finish(hash, redemption) do
    Attesto.CodeStore.validate_redemption!(redemption)
    %{family_id: family, replay_retain_until: deadline} = redemption
    {repo, prefix} = StoreEcto.mutation_context()

    query =
      from a in Authorization,
        where: a.code_hash == ^hash and not is_nil(a.consumed_at) and a.consumed_success == false,
        select: not is_nil(a.access_token_revoked_at)

    updates = [
      consumed_success: true,
      family_id: family,
      replay_retain_until: if(deadline, do: DateTime.from_unix!(deadline))
    ]

    case repo.update_all(preserve_legacy_values(query, updates), [], [prefix: prefix] ++ @claims_query_opts) do
      {1, [revoked]} -> {:ok, revoked}
      {0, _} -> :error
    end
  end

  @impl Attesto.CodeStore
  def delete_unclaimed(criteria) do
    criteria = Attesto.RevocationCriteria.new!(criteria)
    {repo, prefix} = StoreEcto.mutation_context()
    opts = [prefix: prefix] ++ @claims_query_opts

    {:ok, count} =
      repo.transaction(
        fn ->
          query =
            from a in Authorization,
              where: a.consumed_success == false,
              order_by: a.code_hash,
              lock: "FOR UPDATE",
              select: %{code_hash: a.code_hash, consumed_at: a.consumed_at}

          rows =
            case StoreEcto.where_criteria(query, criteria) do
              :none -> []
              query -> repo.all(query, opts)
            end

          live = for %{consumed_at: nil, code_hash: hash} <- rows, do: hash
          claimed = for %{consumed_at: at, code_hash: hash} <- rows, not is_nil(at), do: hash
          {count, _} = repo.delete_all(from(a in Authorization, where: a.code_hash in ^live), opts)

          repo.update_all(
            preserve_legacy_values(
              from(a in Authorization, where: a.code_hash in ^claimed),
              access_token_revoked_at: DateTime.utc_now() |> DateTime.truncate(:second)
            ),
            [],
            opts
          )

          count
        end,
        @claims_query_opts
      )

    {:ok, count}
  end

  @impl Attesto.CodeStore
  def record_access_token_for_code(hash, jti, expiry) do
    {repo, prefix} = StoreEcto.mutation_context()

    query =
      from a in Authorization,
        where: a.code_hash == ^hash and not is_nil(a.consumed_at) and is_nil(a.access_token_jti)

    case repo.update_all(
           preserve_legacy_values(query, access_token_jti: jti, access_token_expires_at: DateTime.from_unix!(expiry)),
           [],
           [prefix: prefix] ++ @claims_query_opts
         ) do
      {1, _} -> :ok
      {0, _} -> raise ArgumentError, "access-token linkage requires a claimed or redeemed code without a token"
    end
  end

  @impl Attesto.CodeStore
  def revoke_access_token_for_code(hash) do
    revoke_links(from a in Authorization, where: a.code_hash == ^hash)
  end

  @impl Attesto.CodeStore
  def revoke_family_access_tokens(family) do
    revoke_links(from a in Authorization, where: a.consumed_success == true and a.family_id == ^family)
  end

  defp revoke_links(query) do
    {repo, prefix} = StoreEcto.mutation_context()
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    repo.update_all(
      preserve_legacy_values(query, access_token_revoked_at: now),
      [],
      [prefix: prefix] ++ @claims_query_opts
    )

    :ok
  end

  @impl Attesto.CodeStore
  def access_token_revoked?(jti) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    opts = [prefix: Config.table_prefix()] ++ @claims_query_opts

    redeemed =
      from a in Authorization,
        where: a.access_token_jti == ^jti and not is_nil(a.access_token_revoked_at) and a.access_token_expires_at > ^now

    # A linked token is revoked once its family's redeemed code row is. Reading
    # the code row, rather than copying the flag onto links, leaves no window
    # in which a link written during containment misses it.
    linked =
      from l in AccessTokenLink,
        join: a in Authorization,
        on: a.family_id == l.family_id,
        where:
          l.jti == ^jti and l.expires_at > ^now and a.consumed_success == true and
            not is_nil(a.access_token_revoked_at)

    repo().exists?(redeemed, opts) or links_table!(fn -> repo().exists?(linked, opts) end)
  end

  @doc false
  # Run at sweeper start: a node started before the 6.2 migration would
  # otherwise boot and fail later, at refresh, token exchange and the
  # revocation check.
  @spec validate_links_schema!(module(), String.t() | nil) :: :ok
  def validate_links_schema!(repo, prefix) when is_atom(repo) and (is_binary(prefix) or is_nil(prefix)) do
    links_table!(fn ->
      repo.all(from(l in AccessTokenLink, select: l.jti, limit: 0), prefix: prefix, log: false, telemetry_event: nil)
    end)

    :ok
  end

  @missing_links_table "AttestoPhoenix: the attesto_access_token_links table does not exist. Generate and apply " <>
                         "it before starting this release: mix attesto_phoenix.gen.migration --upgrade 6.2 " <>
                         "--repo MyApp.Repo (add --schema-prefix when the tables live in another schema)"

  defp links_table!(fun) do
    fun.()
  rescue
    error -> reraise_missing_links(error, __STACKTRACE__)
  end

  # Matched by struct name: Postgrex is the host's dependency, not this
  # package's.
  defp reraise_missing_links(%{__struct__: Postgrex.Error, postgres: %{code: :undefined_table}}, stacktrace),
    do: reraise(RuntimeError, [message: @missing_links_table], stacktrace)

  defp reraise_missing_links(error, stacktrace), do: reraise(error, stacktrace)

  @impl Attesto.CodeStore
  def record_family_access_token(family, jti, expiry)
      when is_binary(family) and family != "" and is_binary(jti) and jti != "" and is_integer(expiry) do
    {repo, prefix} = StoreEcto.mutation_context()
    insert_link(repo, prefix, family, jti, expiry)
  end

  @impl Attesto.CodeStore
  def record_derived_access_token(parent, jti, expiry)
      when is_binary(parent) and is_binary(jti) and jti != "" and is_integer(expiry) do
    {repo, prefix} = StoreEcto.mutation_context()

    case token_family(repo, prefix, parent) do
      nil -> :ok
      family -> insert_link(repo, prefix, family, jti, expiry)
    end
  end

  defp insert_link(repo, prefix, family, jti, expiry) do
    row = %{
      jti: jti,
      family_id: family,
      expires_at: DateTime.from_unix!(expiry),
      inserted_at: DateTime.utc_now() |> DateTime.truncate(:second)
    }

    links_table!(fn ->
      repo.insert_all(AccessTokenLink, [row],
        on_conflict: :nothing,
        conflict_target: [:jti],
        prefix: prefix,
        log: false,
        telemetry_event: nil
      )
    end)

    :ok
  end

  # The family of a token linked at refresh or exchange, or of the token minted
  # at redemption.
  defp token_family(repo, prefix, jti) do
    opts = [prefix: prefix] ++ @claims_query_opts

    links_table!(fn -> repo.one(from(l in AccessTokenLink, where: l.jti == ^jti, select: l.family_id), opts) end) ||
      repo.one(
        from(a in Authorization,
          where: a.access_token_jti == ^jti and a.consumed_success == true and not is_nil(a.family_id),
          select: a.family_id,
          limit: 1
        ),
        opts
      )
  end

  # Capture provenance before any finalization overwrites family_id. Finished
  # legacy rows have already lost that information and must not infer it.
  defp preserve_legacy_values(query, updates) do
    from a in query,
      update: [
        set: [
          authorization_family_id:
            fragment(
              "CASE WHEN ? = false THEN COALESCE(?, ?) ELSE ? END",
              a.consumed_success,
              a.authorization_family_id,
              a.family_id,
              a.authorization_family_id
            )
        ]
      ],
      update: [set: ^updates]
  end

  defp raise_sanitized_insert_error(%Ecto.Changeset{} = original) do
    safe_changeset =
      original.errors
      |> Enum.map(&elem(&1, 0))
      |> Enum.uniq()
      |> Enum.reduce(Ecto.Changeset.change(%Authorization{}), fn field, changeset ->
        Ecto.Changeset.add_error(changeset, field, "authorization code could not be stored")
      end)
      |> ensure_sanitized_error()

    raise Ecto.InvalidChangesetError, action: :insert, changeset: safe_changeset
  end

  defp ensure_sanitized_error(%Ecto.Changeset{errors: []} = changeset) do
    Ecto.Changeset.add_error(changeset, :base, "authorization code could not be stored")
  end

  defp ensure_sanitized_error(%Ecto.Changeset{} = changeset), do: changeset

  defp repo, do: Config.ecto_repo!()
end
