defmodule AttestoPhoenix.Store.Ecto do
  @moduledoc false

  import Ecto.Query, only: [exclude: 2, from: 2]

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Store.Sweeper

  @type mutation_context :: {module(), String.t() | nil}

  @spec mutation_context() :: mutation_context()
  def mutation_context do
    prefix = Config.table_prefix()
    repo = Config.ecto_repo!()
    Sweeper.check_running_for_store(repo, prefix)
    {repo, prefix}
  end

  @doc """
  Take the transaction-scoped advisory lock `(namespace, hashtext(key))`.

  Each distinct lock occupies an entry in PostgreSQL's shared lock table until
  the transaction ends, so a transaction must not take one per row of an
  unbounded result.
  """
  @spec advisory_xact_lock!(module(), integer(), String.t()) :: :ok
  def advisory_xact_lock!(repo, namespace, key) when is_atom(repo) and is_integer(namespace) and is_binary(key) do
    repo.query!(
      "SELECT pg_advisory_xact_lock($1::int4, hashtext($2))",
      [namespace, key],
      log: false,
      telemetry_event: nil
    )

    :ok
  end

  @doc """
  The quoted, prefix-qualified name of `schema`'s table, for SQL that takes no
  bound parameters (`LOCK TABLE`).
  """
  @spec quoted_table(module(), String.t() | nil) :: String.t()
  def quoted_table(schema, prefix) when is_atom(schema) do
    Config.validate_schema_prefix!(prefix)
    table = ~s("#{schema.__schema__(:source)}")
    if prefix, do: ~s("#{prefix}".#{table}), else: table
  end

  @doc """
  Narrow an `update_all` or `delete_all` query to the matching rows that no
  other transaction has locked, and lock those rows. `key` is the table's
  unique key.

  The statement never waits for a row lock, so housekeeping that uses it cannot
  deadlock with a request. Row locks are stored in the rows, so the number of
  rows is not bounded by PostgreSQL's shared lock table. A skipped row still
  matches on the next pass.
  """
  @spec skip_locked(Ecto.Query.t(), atom()) :: Ecto.Query.t()
  def skip_locked(%Ecto.Query{} = query, key) when is_atom(key) do
    available =
      from(r in exclude(query, :update), select: field(r, ^key), lock: "FOR UPDATE SKIP LOCKED")

    from(r in query, where: field(r, ^key) in subquery(available))
  end

  @doc """
  Narrow `query` to the rows that match validated revocation criteria
  (`Attesto.RevocationCriteria.new!/1`).

  The authorization-code and refresh-token tables both carry `subject` and
  `client_id` columns and a JSONB `claims` column, so one definition serves
  both stores and stays the SQL counterpart of
  `Attesto.RevocationCriteria.match?/2`. The session identifier is not a
  column: it is matched inside `claims` under the criteria's `:sid_claim` key
  (`claims->>key = sid`), so no migration is needed to select by session.

  Returns `:none` when a criterion cannot be bound as PostgreSQL `text`; such a
  value cannot equal any stored one.
  """
  @spec where_criteria(Ecto.Queryable.t(), Attesto.RevocationCriteria.t()) :: Ecto.Query.t() | :none
  def where_criteria(query, %{subject: subject, client_id: client_id, sid: sid, sid_claim: sid_claim}) do
    if Enum.all?([subject, client_id, sid, sid_claim], &(is_nil(&1) or text_value?(&1))) do
      query
      |> where_column(:subject, subject)
      |> where_column(:client_id, client_id)
      |> where_session(sid, sid_claim)
    else
      :none
    end
  end

  defp where_column(query, _column, nil), do: query
  defp where_column(query, column, value), do: from(r in query, where: field(r, ^column) == ^value)

  defp where_session(query, nil, _sid_claim), do: query

  defp where_session(query, sid, sid_claim) do
    from(r in query, where: fragment("?->>? = ?", r.claims, ^sid_claim, ^sid))
  end

  @doc """
  Whether `value` can be bound as a PostgreSQL `text` parameter: valid UTF-8
  with no NUL byte. PostgreSQL rejects any other string with error 22021, so a
  lookup key that fails this check cannot match a stored row.
  """
  @spec text_value?(term()) :: boolean()
  def text_value?(value), do: Attesto.Claims.storable_text?(value)
end
