defmodule Mix.Tasks.AttestoPhoenix.Gen.MigrationIntegrationTest do
  @moduledoc """
  Applies the generated migration against PostgreSQL and drives every bundled
  Ecto store through the resulting non-default schema.

  The source-level generator tests catch drift in the rendered migration. This
  test catches the runtime failure that would otherwise be hidden by a table
  name prefix: Ecto's `prefix:` option must select one PostgreSQL schema for
  every store operation, including the migration's indexes and rollback.
  """

  use AttestoPhoenix.DataCase, async: false

  alias AttestoPhoenix.AppEnvSnapshot
  alias AttestoPhoenix.ClientIdMetadata.Cache.Ecto, as: ClientIdMetadataCache
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Store.EctoCIBAStore
  alias AttestoPhoenix.Store.EctoCodeStore
  alias AttestoPhoenix.Store.EctoConsentGrantStore
  alias AttestoPhoenix.Store.EctoDeviceCodeStore
  alias AttestoPhoenix.Store.EctoLogoutSessionStore
  alias AttestoPhoenix.Store.EctoNonceStore
  alias AttestoPhoenix.Store.EctoPARStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias AttestoPhoenix.Store.EctoReplayCheck
  alias AttestoPhoenix.Store.Sweeper
  alias AttestoPhoenix.TestRepo
  alias AttestoPhoenix.TestRepo.Migrations.CreateAttestoPhoenixTables
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo30
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo31
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo34
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo37
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo42
  alias AttestoPhoenix.TestRepo.Migrations.UpgradeAttestoPhoenixTo45
  alias Ecto.Adapters.SQL.Sandbox
  alias Mix.Tasks.AttestoPhoenix.Gen.Migration

  @moduletag :ecto
  @moduletag :tmp_dir

  @store_tables ~w(
    attesto_authorization_codes
    attesto_refresh_tokens
    attesto_refresh_family_revocations
    attesto_device_codes
    attesto_ciba_requests
    attesto_logout_sessions
    dpop_nonces
    dpop_replays
    attesto_pushed_authorization_requests
    attesto_client_id_metadata
    attesto_consent_grants
    attesto_access_token_links
  )

  setup do
    AppEnvSnapshot.ensure_unset!([
      {:attesto_phoenix, AttestoPhoenix.Config},
      {:attesto_phoenix, :table_prefix}
    ])

    :ok
  end

  defmodule Keystore do
    @moduledoc false
  end

  defmodule RestrictedRepo do
    use Ecto.Repo, otp_app: :attesto_phoenix, adapter: Ecto.Adapters.Postgres
  end

  defp migrations_dir(tmp_dir), do: Path.join(tmp_dir, "migrations")

  defp next_migration_version do
    # Keep ad-hoc migration versions above any versions left by an earlier
    # focused test run in the shared database. Ecto treats a lower version as
    # already applied when the schema_migrations table is reused.
    System.os_time(:microsecond)
  end

  defp create_legacy_refresh_table(prefix) do
    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_tokens" (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      token_hash varchar(255) NOT NULL UNIQUE,
      family_id varchar(255) NOT NULL,
      generation integer NOT NULL,
      client_id varchar(255) NOT NULL,
      subject varchar(255) NOT NULL,
      scope varchar(255)[] NOT NULL,
      resource varchar(255)[] NOT NULL,
      claims jsonb NOT NULL,
      family_revoked boolean NOT NULL DEFAULT false,
      expires_at timestamp(0) without time zone NOT NULL
    )
    """)
  end

  defp create_legacy_authorization_table(prefix) do
    # Match the historical generator, not the test repo's deliberately broad
    # support migration: every released generator used varchar(88) for hashes.
    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_authorization_codes" (
      code_hash varchar(88) NOT NULL,
      client_id varchar(255) NOT NULL
    )
    """)
  end

  defp create_authorization_code_index(prefix) do
    TestRepo.query!(
      "CREATE UNIQUE INDEX \"attesto_authorization_codes_code_hash_index\" " <>
        "ON \"#{prefix}\".\"attesto_authorization_codes\" (code_hash)"
    )
  end

  defp with_schema_search_path(prefix, fun) do
    TestRepo.transaction(fn ->
      TestRepo.query!("SET LOCAL search_path = \"#{prefix}\", public")
      fun.()
    end)
  end

  defp create_generation_index(prefix) do
    TestRepo.query!(
      "CREATE UNIQUE INDEX \"attesto_refresh_tokens_family_id_generation_index\" " <>
        "ON \"#{prefix}\".\"attesto_refresh_tokens\" (family_id, generation)"
    )
  end

  defp create_revocation_table(prefix, extra_sql \\ "") do
    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_family_revocations" (
      family_id varchar(255) PRIMARY KEY NOT NULL,
      revoked_at timestamp(0) without time zone NOT NULL
      #{extra_sql}
    )
    """)
  end

  defp assert_tombstone_upgrade_objects(prefix, row_security, force_row_security) do
    assert %{rows: [[true, true, ^row_security, ^force_row_security]]} =
             TestRepo.query!(
               """
               SELECT
                 pg_catalog.to_regclass($1) IS NOT NULL,
                 pg_catalog.to_regclass($2) IS NOT NULL,
                 relation.relrowsecurity,
                 relation.relforcerowsecurity
               FROM pg_catalog.pg_class AS relation
               WHERE relation.oid = pg_catalog.to_regclass($1)
               """,
               [
                 "#{prefix}.attesto_refresh_family_revocations",
                 "#{prefix}.attesto_refresh_tokens_family_id_generation_index"
               ]
             )
  end

  defp compile_generated_upgrade(tmp_dir, prefix, version, module) do
    upgrade = String.replace(version, ".", "_")
    generated_tmp_dir = Path.join(tmp_dir, "generated-#{System.unique_integer([:positive])}")
    generated_migrations_dir = migrations_dir(generated_tmp_dir)

    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      generated_migrations_dir,
      "--schema-prefix",
      prefix,
      "--upgrade",
      version
    ])

    [migration_file] =
      Path.wildcard(Path.join(generated_migrations_dir, "*_upgrade_attesto_phoenix_to_#{upgrade}.exs"))

    compile_migration(migration_file, module)
  end

  defp generated_upgrade(tmp_dir, prefix, version, module) do
    compile_generated_upgrade(tmp_dir, prefix, version, module)
    version_number = next_migration_version()
    assert :ok = Ecto.Migrator.up(TestRepo, version_number, module, log: false)
    {module, version_number}
  end

  test "3.7 upgrade preserves legacy family markers and refuses a lossy rollback", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_replay_37_#{System.unique_integer([:positive])}"
    table = ~s|"#{prefix}"."attesto_authorization_codes"|

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)

    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)

    TestRepo.query!("""
    CREATE TABLE #{table} (
      code_hash varchar(88) PRIMARY KEY,
      family_id varchar(255),
      consumed_success boolean NOT NULL DEFAULT false
    )
    """)

    TestRepo.query!(
      "INSERT INTO #{table} (code_hash, family_id, consumed_success) VALUES ('legacy-code', 'live-family', true)"
    )

    {migration, version} =
      generated_upgrade(tmp_dir, prefix, "3.7", UpgradeAttestoPhoenixTo37)

    assert %{rows: [[nil]]} =
             TestRepo.query!("SELECT replay_retain_until FROM #{table} WHERE code_hash = 'legacy-code'")

    # NULL on an existing successful family is the conservative unbounded
    # marker. Removing the column would restore the old premature cleanup rule.
    assert_raise RuntimeError, ~r/Cannot safely rollback 3.7 migration/, fn ->
      Ecto.Migrator.down(TestRepo, version, migration, log: false)
    end

    assert %{rows: [["replay_retain_until"]]} =
             TestRepo.query!("""
             SELECT column_name
             FROM information_schema.columns
             WHERE table_schema = '#{prefix}'
               AND table_name = 'attesto_authorization_codes'
               AND column_name = 'replay_retain_until'
             """)

    TestRepo.query!("DELETE FROM #{table}")
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)

    assert %{rows: []} =
             TestRepo.query!("""
             SELECT column_name
             FROM information_schema.columns
             WHERE table_schema = '#{prefix}'
               AND table_name = 'attesto_authorization_codes'
               AND column_name = 'replay_retain_until'
             """)
  end

  test "4.2 upgrade backfills stable logout delivery ids and guards leased rollback", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_logout_42_#{System.unique_integer([:positive])}"
    table = ~s|"#{prefix}"."attesto_logout_sessions"|
    first_id = "00000000-0000-0000-0000-000000000001"
    second_id = "00000000-0000-0000-0000-000000000002"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)

    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    TestRepo.query!(~s|CREATE TABLE #{table} (id uuid PRIMARY KEY)|)
    TestRepo.query!(~s|INSERT INTO #{table} (id) VALUES ('#{first_id}'), ('#{second_id}')|)

    assert_raise Postgrex.Error, fn ->
      EctoLogoutSessionStore.validate_retry_schema!(TestRepo, prefix)
    end

    {migration, version} =
      generated_upgrade(tmp_dir, prefix, "4.2", UpgradeAttestoPhoenixTo42)

    assert :ok = EctoLogoutSessionStore.validate_retry_schema!(TestRepo, prefix)

    assert %{rows: [[^first_id, nil, nil, 0], [^second_id, nil, nil, 0]]} =
             TestRepo.query!(
               ~s|SELECT delivery_id, lease_id, lease_expires_at, delivery_attempts FROM #{table} ORDER BY delivery_id|
             )

    assert %{
             rows: [
               ["attesto_logout_sessions_delivery_id_index"],
               ["attesto_logout_sessions_lease_expires_at_index"],
               ["attesto_logout_sessions_lease_id_delivery_id_index"]
             ]
           } =
             TestRepo.query!(
               """
               SELECT indexname
               FROM pg_catalog.pg_indexes
               WHERE schemaname = $1
                 AND indexname IN (
                   'attesto_logout_sessions_delivery_id_index',
                   'attesto_logout_sessions_lease_expires_at_index',
                   'attesto_logout_sessions_lease_id_delivery_id_index'
                 )
               ORDER BY indexname
               """,
               [prefix]
             )

    TestRepo.query!(~s|UPDATE #{table} SET lease_id = 'worker-1' WHERE delivery_id = '#{first_id}'|)

    assert_raise RuntimeError, ~r/Cannot safely rollback 4.2 migration/, fn ->
      Ecto.Migrator.down(TestRepo, version, migration, log: false)
    end

    TestRepo.query!(~s|UPDATE #{table} SET lease_id = NULL, lease_expires_at = NULL|)
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)

    assert %{rows: []} =
             TestRepo.query!(
               """
               SELECT column_name
               FROM information_schema.columns
               WHERE table_schema = $1
                 AND table_name = 'attesto_logout_sessions'
                 AND column_name IN ('delivery_id', 'lease_id', 'lease_expires_at', 'delivery_attempts')
               """,
               [prefix]
             )

    assert_raise Postgrex.Error, fn ->
      EctoLogoutSessionStore.validate_retry_schema!(TestRepo, prefix)
    end
  end

  # Columns that generators before 4.5 created as varchar(255) or
  # varchar(255)[]: {table, scalar columns, list columns}.
  @pre_45_columns [
    {"attesto_authorization_codes", ~w(client_id), ~w(scope resource)},
    {"attesto_refresh_tokens", ~w(client_id acr), ~w(scope resource)},
    {"attesto_device_codes", ~w(client_id), ~w(scope resource granted_scope)},
    {"attesto_ciba_requests", ~w(client_id binding_message acr), ~w(scope resource granted_scope)},
    {"attesto_logout_sessions", ~w(client_id), []}
  ]

  defp create_fresh_schema(tmp_dir, prefix) do
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    generated_dir = Path.join(tmp_dir, "fresh-#{System.unique_integer([:positive])}")

    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(generated_dir),
      "--schema-prefix",
      prefix
    ])

    [file] = Path.wildcard(Path.join(migrations_dir(generated_dir), "*.exs"))
    migration = compile_migration(file, CreateAttestoPhoenixTables)
    assert :ok = Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false, prefix: prefix)
  end

  defp narrow_to_pre_45_layout(prefix) do
    for {table, scalars, lists} <- @pre_45_columns do
      changes =
        Enum.map(scalars, &~s|ALTER COLUMN "#{&1}" TYPE varchar(255)|) ++
          Enum.map(lists, &~s|ALTER COLUMN "#{&1}" TYPE varchar(255)[]|)

      TestRepo.query!(~s|ALTER TABLE "#{prefix}"."#{table}" | <> Enum.join(changes, ", "))
    end
  end

  test "4.5 upgrade widens every request-supplied column to the fresh layout and keeps rows", %{
    tmp_dir: tmp_dir
  } do
    fresh_prefix = "attesto_width_fresh_#{System.unique_integer([:positive])}"
    prefix = "attesto_width_45_#{System.unique_integer([:positive])}"
    table = ~s|"#{prefix}"."attesto_authorization_codes"|
    long_client_id = "https://client.example.com/" <> String.duplicate("a", 2_021)

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{fresh_prefix}" CASCADE|)
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
    end)

    create_fresh_schema(tmp_dir, fresh_prefix)
    create_fresh_schema(tmp_dir, prefix)
    narrow_to_pre_45_layout(prefix)
    refute schema_columns(prefix) == schema_columns(fresh_prefix)

    insert = fn client_id, scope ->
      TestRepo.query!(
        "INSERT INTO #{table} (code_hash, client_id, subject, scope, redirect_uri, expires_at, inserted_at) " <>
          "VALUES ($1, $2, 'subject', $3, 'https://client.example.com/cb', now(), now())",
        ["code-#{System.unique_integer([:positive])}", client_id, scope]
      )
    end

    insert.("legacy-client", ["openid"])

    assert_raise Postgrex.Error, ~r/value too long for type character varying\(255\)/, fn ->
      insert.(long_client_id, ["openid"])
    end

    {migration, version} = generated_upgrade(tmp_dir, prefix, "4.5", UpgradeAttestoPhoenixTo45)

    assert schema_columns(prefix) == schema_columns(fresh_prefix)
    assert schema_indexes(prefix) == schema_indexes(fresh_prefix)
    assert %{rows: [["legacy-client", ["openid"]]]} = TestRepo.query!("SELECT client_id, scope FROM #{table}")

    insert.(long_client_id, ["openid", String.duplicate("s", 300)])

    # Rolling back keeps the wider columns and every stored value.
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)
    assert schema_columns(prefix) == schema_columns(fresh_prefix)
    assert %{rows: [[2]]} = TestRepo.query!("SELECT count(*) FROM #{table}")
  end

  test "4.5 upgrade with a generated nil prefix skips optional tables the installation lacks", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_width_partial_#{System.unique_integer([:positive])}"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)

    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)

    # A refresh-only installation: the optional device, CIBA, and logout tables
    # were never created.
    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_tokens" (
      token_hash varchar(88) NOT NULL UNIQUE,
      client_id varchar(255),
      scope varchar(255)[] NOT NULL DEFAULT ARRAY[]::varchar[],
      resource varchar(255)[] NOT NULL DEFAULT ARRAY[]::varchar[],
      acr varchar(255)
    )
    """)

    Migration.run(["--repo", inspect(TestRepo), "--migrations-path", migrations_dir(tmp_dir), "--upgrade", "4.5"])
    [file] = Path.wildcard(Path.join(migrations_dir(tmp_dir), "*_upgrade_attesto_phoenix_to_4_5.exs"))
    migration = compile_migration(file, UpgradeAttestoPhoenixTo45)

    assert :ok = Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false, prefix: prefix)

    assert %{
             rows: [
               ["acr", "text"],
               ["client_id", "text"],
               ["resource", "character varying[]"],
               ["scope", "character varying[]"]
             ]
           } =
             TestRepo.query!(
               """
               SELECT attname, pg_catalog.format_type(atttypid, atttypmod)
               FROM pg_catalog.pg_attribute
               WHERE attrelid = pg_catalog.to_regclass($1)
                 AND attname IN ('acr', 'client_id', 'scope', 'resource')
               ORDER BY attname
               """,
               ["#{prefix}.attesto_refresh_tokens"]
             )

    assert %{rows: [[nil]]} = TestRepo.query!("SELECT to_regclass($1)", ["#{prefix}.attesto_ciba_requests"])
  end

  defp assert_upgrade_34_ciba_prefix(tmp_dir, prefix, column_type, migrator_opts) do
    TestRepo.query!(~s|CREATE TABLE "#{prefix}"."attesto_ciba_requests" (client_notification_token #{column_type})|)

    migration_dir = Path.join(tmp_dir, "upgrade34")

    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migration_dir,
      "--upgrade",
      "3.4"
    ])

    [file] = Path.wildcard(Path.join(migration_dir, "*_upgrade_attesto_phoenix_to_3_4.exs"))
    migration = compile_migration(file, UpgradeAttestoPhoenixTo34)
    version = next_migration_version()
    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, [log: false] ++ migrator_opts)

    assert %{rows: [["text"]]} =
             TestRepo.query!(
               "SELECT data_type FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_ciba_requests' AND column_name = 'client_notification_token'",
               [prefix]
             )

    assert %{rows: [["attestation_jkt"], ["family_expires_at"]]} =
             TestRepo.query!(
               "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_refresh_tokens' AND column_name IN ('attestation_jkt', 'family_expires_at') ORDER BY column_name",
               [prefix]
             )

    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, [log: false] ++ migrator_opts)
    assert_refresh_34_columns(prefix, 0)

    assert %{rows: [["text"]]} =
             TestRepo.query!(
               "SELECT data_type FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_ciba_requests' AND column_name = 'client_notification_token'",
               [prefix]
             )
  end

  defp refresh_upgrade_34(tmp_dir, runtime_prefix? \\ false) do
    prefix = "attesto_rollback_34_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)

    on_exit(fn ->
      Sandbox.mode(TestRepo, :auto)
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
      Sandbox.mode(TestRepo, :manual)
    end)

    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)
    migration = compile_generated_upgrade(tmp_dir, prefix, "3.4", UpgradeAttestoPhoenixTo34)
    version = next_migration_version()
    migrator_opts = if runtime_prefix?, do: [prefix: prefix], else: []
    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, [log: false] ++ migrator_opts)
    {prefix, migration, version}
  end

  defp insert_refresh_34(prefix, hash, deadline, instance_key, revoked \\ false) do
    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims,
         family_revoked, expires_at, family_expires_at, attestation_jkt)
      VALUES ($1, $1, 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', $2,
              TIMESTAMP '2000-01-01', $3, $4)
      """,
      [hash, revoked, deadline, instance_key]
    )
  end

  defp assert_refresh_34_columns(prefix, count) do
    assert %{rows: [[^count]]} =
             TestRepo.query!(
               "SELECT count(*) FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_refresh_tokens' AND column_name IN ('attestation_jkt', 'family_expires_at')",
               [prefix]
             )
  end

  defp compile_migration(file, module) do
    :code.purge(module)
    :code.delete(module)
    [{^module, _binary}] = Code.compile_file(file)
    module
  end

  defp support_migrations do
    migrations_dir = Path.expand("../../support/migrations", __DIR__)

    migrations_dir
    |> File.ls!()
    |> Enum.filter(&String.ends_with?(&1, ".exs"))
    |> Enum.sort()
    |> Enum.with_index(fn file, index ->
      [{module, _binary} | _] = Code.compile_file(Path.join(migrations_dir, file))
      {index + 1, module}
    end)
  end

  defp schema_columns(prefix) do
    %{rows: rows} =
      TestRepo.query!(
        """
        SELECT
          relation.relname,
          attribute.attname,
          pg_catalog.format_type(attribute.atttypid, attribute.atttypmod),
          attribute.attnotnull,
          COALESCE(pg_catalog.pg_get_expr(default_value.adbin, default_value.adrelid), '')
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace
          ON namespace.oid = relation.relnamespace
        JOIN pg_catalog.pg_attribute AS attribute
          ON attribute.attrelid = relation.oid
        LEFT JOIN pg_catalog.pg_attrdef AS default_value
          ON default_value.adrelid = relation.oid
         AND default_value.adnum = attribute.attnum
        WHERE namespace.nspname = $1
          AND relation.relname = ANY($2)
          AND relation.relkind IN ('r', 'p')
          AND attribute.attnum > 0
          AND NOT attribute.attisdropped
        ORDER BY relation.relname, attribute.attname
        """,
        [prefix, @store_tables]
      )

    rows
  end

  defp schema_indexes(prefix) do
    %{rows: rows} =
      TestRepo.query!(
        """
        SELECT tablename, indexname, indexdef
        FROM pg_catalog.pg_indexes
        WHERE schemaname = $1
          AND tablename = ANY($2)
        ORDER BY tablename, indexname
        """,
        [prefix, @store_tables]
      )

    Enum.map(rows, fn [table, name, definition] ->
      [table, name, String.replace(definition, prefix, "<schema>")]
    end)
  end

  defp prefix_config(prefix) do
    Config.new(
      issuer: "https://issuer.example",
      audience: "https://resource.example",
      keystore: Keystore,
      repo: TestRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _, _ -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      schema_prefix: prefix
    )
  end

  test "support migrations stay identical to the fresh generator schema", %{tmp_dir: tmp_dir} do
    fixture_prefix = "attesto_fixture_#{System.unique_integer([:positive])}"
    generated_prefix = "attesto_contract_#{System.unique_integer([:positive])}"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{fixture_prefix}" CASCADE|)
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{generated_prefix}" CASCADE|)
    end)

    TestRepo.query!(~s|CREATE SCHEMA "#{fixture_prefix}"|)
    TestRepo.query!(~s|CREATE SCHEMA "#{generated_prefix}"|)

    assert [_ | _] =
             Ecto.Migrator.run(TestRepo, support_migrations(), :up,
               all: true,
               log: false,
               prefix: fixture_prefix
             )

    generated_dir = Path.join(tmp_dir, "generated-contract")

    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(generated_dir),
      "--schema-prefix",
      generated_prefix
    ])

    [generated_file] = Path.wildcard(Path.join(migrations_dir(generated_dir), "*.exs"))
    migration = compile_migration(generated_file, CreateAttestoPhoenixTables)
    assert :ok = Ecto.Migrator.up(TestRepo, 1, migration, log: false, prefix: generated_prefix)

    assert schema_columns(fixture_prefix) == schema_columns(generated_prefix)
    assert schema_indexes(fixture_prefix) == schema_indexes(generated_prefix)
  end

  test "applies the generated schema prefix and routes every Ecto store through it", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_generated_#{System.unique_integer([:positive])}"

    # Ecto.Migrator runs migration callbacks in a supervised process. Let that
    # process check out its own connection; the store assertions below are
    # likewise committed and the schema is removed by the cleanup callback.
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
    end)

    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(tmp_dir),
      "--schema-prefix",
      prefix
    ])

    [migration_file] = Path.wildcard(Path.join(migrations_dir(tmp_dir), "*.exs"))

    migration =
      compile_migration(
        migration_file,
        CreateAttestoPhoenixTables
      )

    version = next_migration_version()

    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, log: false)

    config = prefix_config(prefix)
    assert :ok = Sweeper.register_cleanup_worker(config, self())

    Config.with_request_config(config, fn ->
      now = System.system_time(:second)

      assert :ok =
               EctoCodeStore.put(%{
                 code_hash: "generated-code-#{now}",
                 data: %{
                   client_id: "client-1",
                   subject: "subject-1",
                   scope: ["openid"],
                   resource: [],
                   redirect_uri: "https://rp.example/cb",
                   code_challenge: nil,
                   dpop_jkt: nil,
                   family_id: nil,
                   claims: %{}
                 },
                 expires_at: now + 600
               })

      assert {:ok, _} = EctoCodeStore.read("generated-code-#{now}")

      par_uri = "urn:ietf:params:oauth:request_uri:generated-#{now}"
      assert :ok = EctoPARStore.put(par_uri, %{"client_id" => "client-1"}, 600)
      assert {:ok, %{"client_id" => "client-1"}} = EctoPARStore.fetch(par_uri)

      binding = %{
        subject: "subject-1",
        client_id: "client-1",
        redirect_uri: "https://rp.example/cb",
        scope: ["openid"],
        code_challenge: nil,
        code_challenge_method: nil
      }

      assert {:ok, consent_token} = EctoConsentGrantStore.mint(binding, 600)
      assert :ok = EctoConsentGrantStore.consume(consent_token, binding)

      nonce = EctoNonceStore.issue(60)
      assert EctoNonceStore.valid?(nonce)
      assert :ok = EctoNonceStore.accept(nonce, 60)

      assert :ok = EctoReplayCheck.check_and_record("generated-jti-#{now}", 60)

      metadata_url = "https://client.example/generated-#{now}.json"

      assert :ok =
               ClientIdMetadataCache.put(
                 metadata_url,
                 %{"client_id" => metadata_url},
                 DateTime.add(DateTime.utc_now(), 600, :second)
               )

      assert {:ok, %{"client_id" => ^metadata_url}} = ClientIdMetadataCache.get(metadata_url)

      ciba = %{
        auth_req_id_hash: "generated-ciba-#{now}",
        data: %{
          acr_values: [],
          binding_message: nil,
          client_id: "client-1",
          client_notification_token: nil,
          delivery_mode: :poll,
          dpop_jkt: nil,
          resource: [],
          scope: ["openid"],
          subject: "subject-1"
        },
        status: :pending,
        interval: 0,
        expires_at: now + 600,
        last_polled_at: nil
      }

      assert :ok = EctoCIBAStore.put(ciba)
      assert {:ok, _} = EctoCIBAStore.lookup(ciba.auth_req_id_hash)

      device = %{
        device_code_hash: "generated-device-#{now}",
        user_code: "BCDFGHJK",
        data: %{client_id: "client-1", scope: ["openid"], resource: [], dpop_jkt: nil},
        status: :pending,
        expires_at: now + 600,
        last_polled_at: nil
      }

      assert :ok = EctoDeviceCodeStore.put(device)

      # Sandboxed tests run in a transaction; this one does not.
      refute TestRepo.in_transaction?()

      assert {:error, :user_code_taken} =
               EctoDeviceCodeStore.put(%{device | device_code_hash: "generated-device-collision-#{now}"})

      assert {:ok, _} = EctoDeviceCodeStore.get(device.device_code_hash)

      logout = %{
        sid: "generated-sid-#{now}",
        subject: "subject-1",
        client_id: "client-1",
        backchannel_logout_uri: "https://rp.example/logout",
        expires_at: now + 600
      }

      assert :ok = EctoLogoutSessionStore.record(logout)
      assert [%{client_id: "client-1"}] = EctoLogoutSessionStore.targets(%{sid: logout.sid})

      refresh = %{
        token_hash: "generated-refresh-#{now}",
        family_id: "generated-family-#{now}",
        generation: 0,
        data: %{
          subject: "subject-1",
          scope: ["openid"],
          resource: [],
          acr: nil,
          auth_time: nil,
          client_id: "client-1",
          dpop_jkt: nil,
          claims: %{}
        },
        expires_at: now + 600,
        consumed: false
      }

      assert :ok = EctoRefreshStore.insert(refresh)
      assert {:ok, _} = EctoRefreshStore.get(refresh.token_hash)
      assert :ok = EctoRefreshStore.revoke_family(refresh.family_id)
      assert :error = EctoRefreshStore.get(refresh.token_hash)
    end)

    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname = $1)",
               [prefix]
             )

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes"]
             )
  end

  test "3.4 supports a refresh-only installation without creating optional CIBA tables", %{tmp_dir: tmp_dir} do
    prefix = "attesto_refresh_only_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)

    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)
    generated_upgrade(tmp_dir, prefix, "3.4", UpgradeAttestoPhoenixTo34)

    assert %{rows: [["attestation_jkt"], ["family_expires_at"]]} =
             TestRepo.query!(
               "SELECT column_name FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_refresh_tokens' AND column_name IN ('attestation_jkt', 'family_expires_at') ORDER BY column_name",
               [prefix]
             )

    assert %{rows: [[nil]]} =
             TestRepo.query!("SELECT to_regclass($1)", ["#{prefix}.attesto_ciba_requests"])
  end

  test "upgrades a 2.14-era database to 3.0: creates index, table, and backfills revocations", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_upgrade_#{System.unique_integer([:positive])}"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
    end)

    # 1. Create a 2.14.x schema layout with attesto_refresh_tokens (no generation index, no tombstone table)
    TestRepo.query!(~s|CREATE SCHEMA IF NOT EXISTS "#{prefix}"|)

    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_tokens" (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      token_hash varchar(255) NOT NULL UNIQUE,
      family_id varchar(255) NOT NULL,
      generation integer NOT NULL,
      client_id varchar(255) NOT NULL,
      subject varchar(255) NOT NULL,
      scope varchar(255)[] NOT NULL,
      resource varchar(255)[] NOT NULL,
      acr varchar(255),
      auth_time timestamp(0) without time zone,
      cnf jsonb,
      claims jsonb NOT NULL,
      consumed boolean NOT NULL DEFAULT false,
      consumed_at timestamp(0) without time zone,
      successor jsonb,
      family_revoked boolean NOT NULL DEFAULT false,
      expires_at timestamp(0) without time zone NOT NULL,
      parent_hash varchar(255),
      inserted_at timestamp(0) without time zone NOT NULL DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # 2. Seed 2.14.x rows: active family, and revoked families (including multiple rows for one revoked family)
    expires_at = DateTime.utc_now() |> DateTime.add(3600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES
        ('hash-active-0', 'fam-active', 0, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1),
        ('hash-rev-1-gen-0', 'fam-revoked-1', 0, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1),
        ('hash-rev-1-gen-1', 'fam-revoked-1', 1, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1),
        ('hash-rev-2-gen-0', 'fam-revoked-2', 0, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
      """,
      [expires_at]
    )

    # 3. Generate 3.0 upgrade migration
    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(tmp_dir),
      "--schema-prefix",
      prefix,
      "--upgrade",
      "3.0"
    ])

    [migration_file] =
      Path.wildcard(Path.join(migrations_dir(tmp_dir), "*_upgrade_attesto_phoenix_to_3_0.exs"))

    migration =
      compile_migration(
        migration_file,
        UpgradeAttestoPhoenixTo30
      )

    version = next_migration_version()

    # 4. Migrate up
    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, log: false)

    # 5. Verify the revocations table exists and contains exactly the backfilled families
    %{rows: rows} =
      TestRepo.query!(~s|SELECT family_id FROM "#{prefix}"."attesto_refresh_family_revocations" ORDER BY family_id|)

    assert rows == [["fam-revoked-1"], ["fam-revoked-2"]]

    # Verify public was never written to
    assert %{rows: []} =
             TestRepo.query!(
               "SELECT 1 FROM public.attesto_refresh_family_revocations WHERE family_id IN ('fam-revoked-1', 'fam-revoked-2')"
             )

    # 6. Verify generation index enforces uniqueness on (family_id, generation)
    assert_raise Postgrex.Error, ~r/unique_violation/, fn ->
      TestRepo.query!(
        """
        INSERT INTO "#{prefix}"."attesto_refresh_tokens"
          (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
        VALUES
        ('hash-collision', 'fam-active', 0, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1)
        """,
        [expires_at]
      )
    end

    # Historical host CIBA tables used varchar(255). Preserve an existing
    # notification token while widening the column in the combined upgrade.
    TestRepo.query!(~s|CREATE TABLE "#{prefix}"."attesto_ciba_requests" (client_notification_token varchar(255))|)
    TestRepo.query!(~s|INSERT INTO "#{prefix}"."attesto_ciba_requests" VALUES ('existing-token')|)

    # Current code requires both additive refresh columns; apply the combined
    # upgrade before exercising the current schema against legacy rows.
    generated_upgrade(tmp_dir, prefix, "3.4", UpgradeAttestoPhoenixTo34)

    assert %{rows: [[nil, nil]]} =
             TestRepo.query!(
               ~s|SELECT family_expires_at, attestation_jkt FROM "#{prefix}"."attesto_refresh_tokens" WHERE token_hash = 'hash-active-0'|
             )

    assert %{rows: [["text"]]} =
             TestRepo.query!(
               "SELECT data_type FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'attesto_ciba_requests' AND column_name = 'client_notification_token'",
               [prefix]
             )

    assert %{rows: [["existing-token"]]} =
             TestRepo.query!(~s|SELECT client_notification_token FROM "#{prefix}"."attesto_ciba_requests"|)

    token = String.duplicate("A", 1024)

    assert %{rows: [[^token]]} =
             TestRepo.query!(
               ~s|INSERT INTO "#{prefix}"."attesto_ciba_requests" VALUES ($1) RETURNING client_notification_token|,
               [token]
             )

    # 7. Verify EctoRefreshStore runtime integration
    config = prefix_config(prefix)

    Config.with_request_config(config, fn ->
      assert {:ok, %{family_id: "fam-active"}} = EctoRefreshStore.get("hash-active-0")
      assert :error = EctoRefreshStore.get("hash-rev-1-gen-0")
      assert :error = EctoRefreshStore.get("hash-rev-1-gen-1")
      assert :error = EctoRefreshStore.get("hash-rev-2-gen-0")
    end)

    # 8. Test guarded rollback: an actual runtime revocation without a 2.x
    # legacy row must abort rollback. This exercises the same EctoRefreshStore
    # path that creates tombstones in a live 3.x deployment.
    Config.with_request_config(config, fn ->
      assert :ok = EctoRefreshStore.revoke_family("fam-post-3-0")
    end)

    assert_raise RuntimeError, ~r/Cannot safely rollback 3\.0 migration/, fn ->
      Ecto.Migrator.down(TestRepo, version, migration, log: false)
    end

    # Verify schema state was preserved
    assert %{rows: [[_]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_family_revocations"]
             )

    # Clean up orphan post-3.0 tombstone
    TestRepo.query!(~s|DELETE FROM "#{prefix}"."attesto_refresh_family_revocations" WHERE family_id = 'fam-post-3-0'|)

    # A single revoked row is not enough when another legacy row in the same
    # family remains usable. Rolling back that mixed family would let 2.x load
    # the false row after the durable tombstone disappears.
    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES
        ('hash-rev-1-mixed', 'fam-revoked-1', 2, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1)
      """,
      [expires_at]
    )

    assert_raise RuntimeError, ~r/Cannot safely rollback 3\.0 migration/, fn ->
      Ecto.Migrator.down(TestRepo, version, migration, log: false)
    end

    TestRepo.query!(~s|DELETE FROM "#{prefix}"."attesto_refresh_tokens" WHERE token_hash = 'hash-rev-1-mixed'|)

    # 9. Migrate down cleanly now that every tombstoned family's 2.x rows are
    # all marked revoked.
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)

    # Revocation table dropped
    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_family_revocations"]
             )

    # Generation index dropped: duplicate generation insert now succeeds
    assert %{num_rows: 1} =
             TestRepo.query!(
               """
               INSERT INTO "#{prefix}"."attesto_refresh_tokens"
                 (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
               VALUES
                 ('hash-collision-allowed', 'fam-active', 0, 'client-1', 'sub-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1)
               """,
               [expires_at]
             )
  end

  test "3.0 adopts exact pre-existing index and tombstone objects in every partial state", %{
    tmp_dir: tmp_dir
  } do
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    for existing <- [:index, :table, :both] do
      prefix = "attesto_adopt_#{existing}_#{System.unique_integer([:positive])}"
      TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
      create_legacy_refresh_table(prefix)

      on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)

      expires_at = DateTime.utc_now() |> DateTime.add(600, :second) |> DateTime.truncate(:second)

      TestRepo.query!(
        """
        INSERT INTO "#{prefix}"."attesto_refresh_tokens"
          (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
        VALUES ('adopt-#{existing}', 'adopt-family-#{existing}', 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
        """,
        [expires_at]
      )

      if existing in [:index, :both], do: create_generation_index(prefix)
      if existing in [:table, :both], do: create_revocation_table(prefix)

      {_migration, version} = generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

      assert %{rows: [[true]]} =
               TestRepo.query!(
                 "SELECT EXISTS (SELECT 1 FROM pg_class WHERE oid = to_regclass($1))",
                 ["#{prefix}.attesto_refresh_tokens_family_id_generation_index"]
               )

      expected_family = "adopt-family-#{existing}"

      assert %{rows: [[^expected_family]]} =
               TestRepo.query!(~s|SELECT family_id FROM "#{prefix}"."attesto_refresh_family_revocations"|)

      # The successful migration owns adopted objects too; its guarded down
      # removes both objects after preserving the legacy revocation row.
      assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)

      assert %{rows: [[nil]]} =
               TestRepo.query!(
                 "SELECT to_regclass($1)",
                 ["#{prefix}.attesto_refresh_family_revocations"]
               )

      assert %{rows: [[nil]]} =
               TestRepo.query!(
                 "SELECT to_regclass($1)",
                 ["#{prefix}.attesto_refresh_tokens_family_id_generation_index"]
               )
    end
  end

  test "3.0 rejects malformed canonical objects before mutation and rolls back new DDL", %{
    tmp_dir: tmp_dir
  } do
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    malformed_index_prefix = "attesto_bad_index_#{System.unique_integer([:positive])}"
    TestRepo.query!(~s|CREATE SCHEMA "#{malformed_index_prefix}"|)
    create_legacy_refresh_table(malformed_index_prefix)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{malformed_index_prefix}" CASCADE|) end)

    TestRepo.query!(
      "CREATE UNIQUE INDEX \"attesto_refresh_tokens_family_id_generation_index\" " <>
        "ON \"#{malformed_index_prefix}\".\"attesto_refresh_tokens\" (generation)"
    )

    migration = compile_generated_upgrade(tmp_dir, malformed_index_prefix, "3.0", UpgradeAttestoPhoenixTo30)

    assert_raise RuntimeError, ~r/exact expected definition/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{malformed_index_prefix}.attesto_refresh_family_revocations"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT to_regclass($1) IS NOT NULL",
               ["#{malformed_index_prefix}.attesto_refresh_tokens_family_id_generation_index"]
             )

    malformed_table_prefix = "attesto_bad_table_#{System.unique_integer([:positive])}"
    TestRepo.query!(~s|CREATE SCHEMA "#{malformed_table_prefix}"|)
    create_legacy_refresh_table(malformed_table_prefix)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{malformed_table_prefix}" CASCADE|) end)
    create_revocation_table(malformed_table_prefix, ", extra text")

    migration = compile_generated_upgrade(tmp_dir, malformed_table_prefix, "3.0", UpgradeAttestoPhoenixTo30)

    assert_raise RuntimeError, ~r/exact expected definition/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{malformed_table_prefix}.attesto_refresh_tokens_family_id_generation_index"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT to_regclass($1) IS NOT NULL",
               ["#{malformed_table_prefix}.attesto_refresh_family_revocations"]
             )
  end

  test "3.0 rejects an adopted tombstone table whose trigger can suppress the backfill", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_triggered_tombstone_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)
    create_revocation_table(prefix)

    expires_at = DateTime.utc_now() |> DateTime.add(600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES ('triggered-adoption', 'triggered-family', 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
      """,
      [expires_at]
    )

    TestRepo.query!("""
    CREATE FUNCTION "#{prefix}".suppress_tombstone_insert()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    BEGIN
      RETURN NULL;
    END
    $function$
    """)

    TestRepo.query!(
      ~s|CREATE TRIGGER suppress_tombstone_insert BEFORE INSERT ON "#{prefix}"."attesto_refresh_family_revocations" FOR EACH ROW EXECUTE FUNCTION "#{prefix}".suppress_tombstone_insert()|
    )

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

    assert_raise RuntimeError, ~r/user_triggers_present/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_tokens_family_id_generation_index"]
             )

    assert %{rows: [[0]]} =
             TestRepo.query!(~s|SELECT count(*) FROM "#{prefix}"."attesto_refresh_family_revocations"|)
  end

  test "3.0 rollback preserves objects when tombstone behavior has drifted", %{tmp_dir: tmp_dir} do
    prefix = "attesto_tombstone_drift_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)

    expires_at = DateTime.utc_now() |> DateTime.add(600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES ('rollback-drift', 'rollback-drift-family', 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
      """,
      [expires_at]
    )

    {_migration, version} = generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

    table = ~s|"#{prefix}"."attesto_refresh_family_revocations"|

    # FORCE is an independent catalog flag and PostgreSQL permits it while RLS
    # itself is disabled. Pin that state so validation cannot accidentally
    # collapse the two checks.
    TestRepo.query!("ALTER TABLE #{table} FORCE ROW LEVEL SECURITY")

    assert_raise RuntimeError, ~r/force_row_level_security_enabled/, fn ->
      Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
    end

    assert_tombstone_upgrade_objects(prefix, false, true)
    TestRepo.query!("ALTER TABLE #{table} NO FORCE ROW LEVEL SECURITY")

    TestRepo.query!("ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY")

    assert_raise RuntimeError, ~r/row_level_security_enabled/, fn ->
      Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
    end

    assert_tombstone_upgrade_objects(prefix, true, false)
    TestRepo.query!("ALTER TABLE #{table} DISABLE ROW LEVEL SECURITY")

    # A dormant policy still belongs to the host and would be silently lost if
    # rollback dropped the table, so reject it even while RLS is disabled.
    TestRepo.query!("CREATE POLICY preserve_known_families ON #{table} USING (family_id <> '')")

    assert_raise RuntimeError, ~r/row_policies_present/, fn ->
      Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
    end

    assert_tombstone_upgrade_objects(prefix, false, false)
    TestRepo.query!("DROP POLICY preserve_known_families ON #{table}")

    TestRepo.query!("""
    CREATE FUNCTION "#{prefix}".accept_tombstone_insert()
    RETURNS trigger
    LANGUAGE plpgsql
    AS $function$
    BEGIN
      RETURN NEW;
    END
    $function$
    """)

    TestRepo.query!(
      ~s|CREATE TRIGGER accept_tombstone_insert BEFORE INSERT ON "#{prefix}"."attesto_refresh_family_revocations" FOR EACH ROW EXECUTE FUNCTION "#{prefix}".accept_tombstone_insert()|
    )

    TestRepo.query!(
      ~s|CREATE RULE preserve_tombstones AS ON DELETE TO "#{prefix}"."attesto_refresh_family_revocations" DO INSTEAD NOTHING|
    )

    assert_raise RuntimeError,
                 ~r/user_triggers_present.*rewrite_rules_present/s,
                 fn ->
                   Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
                 end

    assert_tombstone_upgrade_objects(prefix, false, false)
    TestRepo.query!("DROP TRIGGER accept_tombstone_insert ON #{table}")
    TestRepo.query!("DROP RULE preserve_tombstones ON #{table}")
    TestRepo.query!(~s|DROP FUNCTION "#{prefix}".accept_tombstone_insert()|)

    assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
  end

  test "3.0 refuses an unlogged source table and rolls back its new objects", %{tmp_dir: tmp_dir} do
    prefix = "attesto_unlogged_refresh_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)
    TestRepo.query!(~s|ALTER TABLE "#{prefix}"."attesto_refresh_tokens" SET UNLOGGED|)

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

    assert_raise RuntimeError, ~r/table_not_permanent/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_tokens_family_id_generation_index"]
             )

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_family_revocations"]
             )
  end

  test "3.0 duplicate family generations abort atomically before creating the tombstone", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_duplicate_generation_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)

    expires_at = DateTime.utc_now() |> DateTime.add(600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES
        ('duplicate-one', 'duplicate-family', 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1),
        ('duplicate-two', 'duplicate-family', 0, 'client', 'subject', ARRAY['openid'], ARRAY[]::varchar[], '{}', false, $1)
      """,
      [expires_at]
    )

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

    assert_raise Postgrex.Error, ~r/unique_violation/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_tokens_family_id_generation_index"]
             )

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_refresh_family_revocations"]
             )

    assert %{rows: [[2]]} =
             TestRepo.query!(~s|SELECT count(*) FROM "#{prefix}"."attesto_refresh_tokens"|)
  end

  test "3.0 rollback refuses canonical objects changed after the forward migration", %{tmp_dir: tmp_dir} do
    prefix = "attesto_rollback_drift_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_refresh_table(prefix)

    {_migration, version} = generated_upgrade(tmp_dir, prefix, "3.0", UpgradeAttestoPhoenixTo30)

    TestRepo.query!(
      "CREATE INDEX \"unexpected_revocation_time_index\" " <>
        "ON \"#{prefix}\".\"attesto_refresh_family_revocations\" (revoked_at)"
    )

    assert_raise RuntimeError, ~r/Cannot safely rollback 3\.0 migration.*family-revocation/s, fn ->
      Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
    end

    TestRepo.query!(~s|DROP INDEX "#{prefix}"."unexpected_revocation_time_index"|)

    TestRepo.query!(~s|DROP INDEX "#{prefix}"."attesto_refresh_tokens_family_id_generation_index"|)

    TestRepo.query!(
      "CREATE UNIQUE INDEX \"attesto_refresh_tokens_family_id_generation_index\" " <>
        "ON \"#{prefix}\".\"attesto_refresh_tokens\" (generation)"
    )

    assert_raise RuntimeError, ~r/Cannot safely rollback 3\.0 migration.*generation index/s, fn ->
      Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
    end

    TestRepo.query!(~s|DROP INDEX "#{prefix}"."attesto_refresh_tokens_family_id_generation_index"|)

    create_generation_index(prefix)
    assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo30, log: false)
  end

  test "3.1 promotes the historical authorization-code index and reverses it", %{tmp_dir: tmp_dir} do
    prefix = "attesto_code_promote_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)
    create_authorization_code_index(prefix)

    assert %{rows: [[92]]} =
             TestRepo.query!(
               "SELECT atttypmod FROM pg_attribute " <>
                 "WHERE attrelid = to_regclass($1) AND attname = 'code_hash'",
               ["#{prefix}.attesto_authorization_codes"]
             )

    # PostgreSQL resolves the unqualified USING INDEX name in the qualified
    # target table's own schema; the migration does not alter search_path.
    {_migration, version} =
      generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert %{rows: [[1]]} =
             TestRepo.query!(
               "SELECT count(*) FROM pg_constraint WHERE conrelid = to_regclass($1) " <>
                 "AND conname = 'attesto_authorization_codes_pkey' AND contype = 'p'",
               ["#{prefix}.attesto_authorization_codes"]
             )

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes_code_hash_index"]
             )

    promoted_index = "#{prefix}.attesto_authorization_codes_pkey"

    assert %{rows: [[^promoted_index]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)::text",
               ["#{prefix}.attesto_authorization_codes_pkey"]
             )

    assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo31, log: false)

    assert %{rows: [[nil]]} =
             TestRepo.query!(
               "SELECT to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes_pkey"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT to_regclass($1) IS NOT NULL",
               ["#{prefix}.attesto_authorization_codes_code_hash_index"]
             )
  end

  test "3.1 preserves replica identity using the promoted primary-key index", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_code_identity_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)
    create_authorization_code_index(prefix)

    with_schema_search_path(prefix, fn ->
      TestRepo.query!(
        ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
          ~s|REPLICA IDENTITY USING INDEX "attesto_authorization_codes_code_hash_index"|
      )
    end)

    {_migration, version} =
      generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert %{rows: [["i"]]} =
             TestRepo.query!(
               "SELECT relreplident::text FROM pg_class WHERE oid = to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT indisreplident FROM pg_index WHERE indexrelid = to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes_pkey"]
             )

    assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo31, log: false)

    assert %{rows: [["i"]]} =
             TestRepo.query!(
               "SELECT relreplident::text FROM pg_class WHERE oid = to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT indisreplident FROM pg_index WHERE indexrelid = to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes_code_hash_index"]
             )
  end

  test "3.1 leaves another replica-identity index selected during rollback", %{tmp_dir: tmp_dir} do
    prefix = "attesto_code_other_identity_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)
    create_authorization_code_index(prefix)

    TestRepo.query!(
      "CREATE UNIQUE INDEX \"authorization_codes_client_index\" " <>
        "ON \"#{prefix}\".\"attesto_authorization_codes\" (client_id, code_hash)"
    )

    with_schema_search_path(prefix, fn ->
      TestRepo.query!(
        ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
          ~s|REPLICA IDENTITY USING INDEX "authorization_codes_client_index"|
      )
    end)

    {_migration, version} =
      generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert :ok = Ecto.Migrator.down(TestRepo, version, UpgradeAttestoPhoenixTo31, log: false)

    assert %{rows: [["i"]]} =
             TestRepo.query!(
               "SELECT relreplident::text FROM pg_class WHERE oid = to_regclass($1)",
               ["#{prefix}.attesto_authorization_codes"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT indisreplident FROM pg_index WHERE indexrelid = to_regclass($1)",
               ["#{prefix}.authorization_codes_client_index"]
             )
  end

  test "3.1 safely adopts an exact already-promoted primary key", %{tmp_dir: tmp_dir} do
    prefix = "attesto_code_already_promoted_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)

    TestRepo.query!(
      ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
        "ADD CONSTRAINT attesto_authorization_codes_pkey PRIMARY KEY (code_hash)"
    )

    {_migration, _version} =
      generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert %{rows: [[1]]} =
             TestRepo.query!(
               "SELECT count(*) FROM pg_constraint WHERE conrelid = to_regclass($1) " <>
                 "AND conname = 'attesto_authorization_codes_pkey' AND contype = 'p'",
               ["#{prefix}.attesto_authorization_codes"]
             )
  end

  test "3.1 reports coexisting historical index obstacle when promoted primary key already exists", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_code_coexisting_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)

    TestRepo.query!(
      ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
        "ADD CONSTRAINT attesto_authorization_codes_pkey PRIMARY KEY (code_hash)"
    )

    TestRepo.query!(
      "CREATE UNIQUE INDEX attesto_authorization_codes_code_hash_index " <>
        ~s|ON "#{prefix}"."attesto_authorization_codes" (code_hash)|
    )

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    error =
      assert_raise RuntimeError, fn ->
        Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
      end

    assert error.message =~ "historical_index_coexists_with_primary_key"
    refute error.message =~ "primary_key_definition_mismatch"
    assert error.message =~ "drop the leftover attesto_authorization_codes_code_hash_index"
  end

  test "3.1 rejects an already-promoted key whose code-hash column uses a custom collation", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_code_bad_collation_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)

    TestRepo.query!(
      ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
        ~s|ALTER COLUMN code_hash TYPE varchar(88) COLLATE "C"|
    )

    TestRepo.query!(
      ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
        "ADD CONSTRAINT attesto_authorization_codes_pkey PRIMARY KEY (code_hash)"
    )

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert_raise RuntimeError, ~r/exact historical or already-promoted layout/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[1]]} =
             TestRepo.query!(
               "SELECT count(*) FROM pg_constraint WHERE conrelid = to_regclass($1) " <>
                 "AND conname = 'attesto_authorization_codes_pkey' AND contype = 'p'",
               ["#{prefix}.attesto_authorization_codes"]
             )
  end

  test "3.1 rejects a canonical index with the wrong definition before promotion", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_code_bad_index_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)

    TestRepo.query!(
      "CREATE UNIQUE INDEX \"attesto_authorization_codes_code_hash_index\" " <>
        "ON \"#{prefix}\".\"attesto_authorization_codes\" (client_id)"
    )

    migration = compile_generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert_raise RuntimeError, ~r/exact historical or already-promoted layout/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end

    assert %{rows: [[0]]} =
             TestRepo.query!(
               "SELECT count(*) FROM pg_constraint WHERE conrelid = to_regclass($1) AND contype = 'p'",
               ["#{prefix}.attesto_authorization_codes"]
             )

    assert %{rows: [[true]]} =
             TestRepo.query!(
               "SELECT to_regclass($1) IS NOT NULL",
               ["#{prefix}.attesto_authorization_codes_code_hash_index"]
             )
  end

  test "3.1 rejects a canonical code-hash column with a default", %{tmp_dir: tmp_dir} do
    prefix = "attesto_code_default_#{System.unique_integer([:positive])}"
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|) end)
    TestRepo.query!(~s|CREATE SCHEMA "#{prefix}"|)
    create_legacy_authorization_table(prefix)

    TestRepo.query!(
      ~s|ALTER TABLE "#{prefix}"."attesto_authorization_codes" | <>
        "ALTER COLUMN code_hash SET DEFAULT 'unexpected'"
    )

    create_authorization_code_index(prefix)
    migration = compile_generated_upgrade(tmp_dir, prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert_raise RuntimeError, ~r/code_hash_has_default/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), migration, log: false)
    end
  end

  test "3.1 refuses unlogged and inherited authorization-code tables", %{tmp_dir: tmp_dir} do
    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    unlogged_prefix = "attesto_code_unlogged_#{System.unique_integer([:positive])}"
    TestRepo.query!(~s|CREATE SCHEMA "#{unlogged_prefix}"|)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{unlogged_prefix}" CASCADE|) end)
    create_legacy_authorization_table(unlogged_prefix)
    create_authorization_code_index(unlogged_prefix)
    TestRepo.query!(~s|ALTER TABLE "#{unlogged_prefix}"."attesto_authorization_codes" SET UNLOGGED|)

    unlogged_migration =
      compile_generated_upgrade(tmp_dir, unlogged_prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert_raise RuntimeError, ~r/table_not_permanent/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), unlogged_migration, log: false)
    end

    inherited_prefix = "attesto_code_inherited_#{System.unique_integer([:positive])}"
    TestRepo.query!(~s|CREATE SCHEMA "#{inherited_prefix}"|)
    on_exit(fn -> TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{inherited_prefix}" CASCADE|) end)
    create_legacy_authorization_table(inherited_prefix)
    create_authorization_code_index(inherited_prefix)

    TestRepo.query!("""
    CREATE TABLE "#{inherited_prefix}"."authorization_code_parent" (
      code_hash varchar(88) NOT NULL,
      client_id varchar(255) NOT NULL
    )
    """)

    TestRepo.query!(
      ~s|ALTER TABLE "#{inherited_prefix}"."attesto_authorization_codes" | <>
        ~s|INHERIT "#{inherited_prefix}"."authorization_code_parent"|
    )

    inherited_migration =
      compile_generated_upgrade(tmp_dir, inherited_prefix, "3.1", UpgradeAttestoPhoenixTo31)

    assert_raise RuntimeError, ~r/table_partitioned_or_inherited/, fn ->
      Ecto.Migrator.up(TestRepo, next_migration_version(), inherited_migration, log: false)
    end
  end

  test "3.4 rollback preserves unused legacy rows and leaves long CIBA tokens intact", %{tmp_dir: tmp_dir} do
    {prefix, migration, version} = refresh_upgrade_34(tmp_dir)
    insert_refresh_34(prefix, "legacy", nil, nil)
    token = String.duplicate("n", 1024)
    TestRepo.query!(~s|CREATE TABLE "#{prefix}"."attesto_ciba_requests" (client_notification_token text)|)
    TestRepo.query!(~s|INSERT INTO "#{prefix}"."attesto_ciba_requests" VALUES ($1)|, [token])

    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)
    assert_refresh_34_columns(prefix, 0)
    assert %{rows: [["legacy"]]} = TestRepo.query!(~s|SELECT token_hash FROM "#{prefix}"."attesto_refresh_tokens"|)

    assert %{rows: [[^token]]} =
             TestRepo.query!(~s|SELECT client_notification_token FROM "#{prefix}"."attesto_ciba_requests"|)
  end

  test "3.4 rollback refuses any stored security state and succeeds after reviewed row removal", %{tmp_dir: tmp_dir} do
    for {deadline, instance_key} <- [{123, nil}, {nil, String.duplicate("k", 43)}, {123, ""}, {nil, ""}] do
      {prefix, migration, version} = refresh_upgrade_34(tmp_dir)
      insert_refresh_34(prefix, "legacy", nil, nil)
      insert_refresh_34(prefix, "bound", deadline, instance_key, true)

      # Even an expired, revoked row hidden by a host RLS policy retains state.
      # A privileged migration sees it; an RLS-constrained migration must error
      # rather than treating the filtered table as empty.
      TestRepo.query!(~s|ALTER TABLE "#{prefix}"."attesto_refresh_tokens" ENABLE ROW LEVEL SECURITY|)
      TestRepo.query!(~s|ALTER TABLE "#{prefix}"."attesto_refresh_tokens" FORCE ROW LEVEL SECURITY|)
      TestRepo.query!(~s|CREATE POLICY hide_rows ON "#{prefix}"."attesto_refresh_tokens" USING (false)|)

      assert_raise RuntimeError, ~r/Cannot safely rollback 3.4 migration/, fn ->
        Ecto.Migrator.down(TestRepo, version, migration, log: false)
      end

      assert_refresh_34_columns(prefix, 2)

      assert %{rows: [[^deadline, ^instance_key]]} =
               TestRepo.query!(
                 ~s|SELECT family_expires_at, attestation_jkt FROM "#{prefix}"."attesto_refresh_tokens" WHERE token_hash = 'bound'|
               )

      TestRepo.query!(~s|DELETE FROM "#{prefix}"."attesto_refresh_tokens" WHERE token_hash = 'bound'|)
      assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)
      assert_refresh_34_columns(prefix, 0)
    end
  end

  test "3.4 rollback waits for a concurrent writer before checking security state", %{tmp_dir: tmp_dir} do
    {prefix, migration, version} = refresh_upgrade_34(tmp_dir)
    insert_refresh_34(prefix, "concurrent", nil, nil)
    test_pid = self()

    writer =
      Task.async(fn ->
        TestRepo.transaction(fn ->
          TestRepo.query!(
            ~s|UPDATE "#{prefix}"."attesto_refresh_tokens" SET family_expires_at = 123 WHERE token_hash = 'concurrent'|
          )

          send(test_pid, :writer_locked)

          receive do
            :commit -> :ok
          after
            5_000 -> raise "writer release timed out"
          end
        end)
      end)

    assert_receive :writer_locked

    rollback =
      Task.async(fn ->
        try do
          Ecto.Migrator.down(TestRepo, version, migration, log: false)
        rescue
          error in RuntimeError -> {:refused, Exception.message(error)}
        end
      end)

    assert Task.yield(rollback, 100) == nil
    send(writer.pid, :commit)
    assert {:ok, :ok} = Task.await(writer)
    assert {:refused, message} = Task.await(rollback)
    assert message =~ "Cannot safely rollback 3.4 migration"
    assert_refresh_34_columns(prefix, 2)
  end

  test "3.4 rollback errors instead of losing state hidden from a restricted RLS role", %{tmp_dir: tmp_dir} do
    {prefix, migration, version} = refresh_upgrade_34(tmp_dir, true)
    role = "attesto_migration_role_#{System.unique_integer([:positive])}"
    table = ~s|"#{prefix}"."attesto_refresh_tokens"|
    insert_refresh_34(prefix, "hidden", 123, nil)
    TestRepo.query!(~s|CREATE ROLE "#{role}" NOSUPERUSER NOBYPASSRLS|)

    on_exit(fn ->
      Sandbox.mode(TestRepo, :auto)
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
      TestRepo.query!(~s|DROP ROLE "#{role}"|)
      Sandbox.mode(TestRepo, :manual)
    end)

    TestRepo.query!(~s|GRANT USAGE, CREATE ON SCHEMA "#{prefix}" TO "#{role}"|)
    TestRepo.query!(~s|ALTER TABLE "#{prefix}"."schema_migrations" OWNER TO "#{role}"|)
    TestRepo.query!(~s|ALTER TABLE #{table} OWNER TO "#{role}"|)
    TestRepo.query!(~s|ALTER TABLE #{table} ENABLE ROW LEVEL SECURITY|)
    TestRepo.query!(~s|ALTER TABLE #{table} FORCE ROW LEVEL SECURITY|)
    TestRepo.query!(~s|CREATE POLICY hide_rows ON #{table} USING (false)|)

    config =
      TestRepo.config()
      |> Keyword.drop([:pool, :name])
      |> Keyword.put(:pool_size, 2)
      |> Keyword.put(:after_connect, fn connection ->
        Postgrex.query!(connection, ~s|SET ROLE "#{role}"|, [])
      end)

    start_supervised!({RestrictedRepo, config})

    # A restricted role cannot mistake an RLS-filtered table for a table
    # without security state when executing the real DDL transaction.
    assert_raise Postgrex.Error, ~r/row-level security/, fn ->
      Ecto.Migrator.down(RestrictedRepo, version, migration, prefix: prefix, log: false)
    end

    assert_refresh_34_columns(prefix, 2)
    assert %{rows: [[123]]} = TestRepo.query!(~s|SELECT family_expires_at FROM #{table}|)
  end

  test "upgrade migration with generated nil prefix uses Ecto.Migrator runtime prefix", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_mig_rt_#{System.unique_integer([:positive])}"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
    end)

    TestRepo.query!(~s|CREATE SCHEMA IF NOT EXISTS "#{prefix}"|)

    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_tokens" (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      token_hash varchar(255) NOT NULL UNIQUE,
      family_id varchar(255) NOT NULL,
      generation integer NOT NULL,
      client_id varchar(255) NOT NULL,
      subject varchar(255) NOT NULL,
      scope varchar(255)[] NOT NULL,
      resource varchar(255)[] NOT NULL,
      claims jsonb NOT NULL,
      family_revoked boolean NOT NULL DEFAULT false,
      expires_at timestamp(0) without time zone NOT NULL
    )
    """)

    expires_at = DateTime.utc_now() |> DateTime.add(3600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES
        ('hash-rev-runtime', 'fam-revoked-runtime', 0, 'c-1', 's-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
      """,
      [expires_at]
    )

    # Generate with prefix: nil
    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(tmp_dir),
      "--upgrade",
      "3.0"
    ])

    [migration_file] =
      Path.wildcard(Path.join(migrations_dir(tmp_dir), "*_upgrade_attesto_phoenix_to_3_0.exs"))

    migration =
      compile_migration(
        migration_file,
        UpgradeAttestoPhoenixTo30
      )

    version = next_migration_version()

    # Run with Ecto.Migrator prefix: option
    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, prefix: prefix, log: false)

    assert_upgrade_34_ciba_prefix(tmp_dir, prefix, "varchar(255)", prefix: prefix)

    # Target schema has the tombstone
    %{rows: rows} =
      TestRepo.query!(~s|SELECT family_id FROM "#{prefix}"."attesto_refresh_family_revocations"|)

    assert rows == [["fam-revoked-runtime"]]

    # Public was never written to
    assert %{rows: []} =
             TestRepo.query!(
               "SELECT 1 FROM public.attesto_refresh_family_revocations WHERE family_id = 'fam-revoked-runtime'"
             )

    # Down with prefix: prefix
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, prefix: prefix, log: false)

    assert %{rows: [[nil]]} =
             TestRepo.query!("SELECT to_regclass($1)", ["#{prefix}.attesto_refresh_family_revocations"])
  end

  test "upgrade migration with generated nil prefix uses repo migration_default_prefix", %{
    tmp_dir: tmp_dir
  } do
    prefix = "attesto_repo_dp_#{System.unique_integer([:positive])}"

    Sandbox.mode(TestRepo, :auto)
    on_exit(fn -> Sandbox.mode(TestRepo, :manual) end)

    previous_repo_config = Application.fetch_env!(:attesto_phoenix, TestRepo)

    on_exit(fn ->
      TestRepo.query!(~s|DROP SCHEMA IF EXISTS "#{prefix}" CASCADE|)
      Application.put_env(:attesto_phoenix, TestRepo, previous_repo_config)
    end)

    Application.put_env(
      :attesto_phoenix,
      TestRepo,
      Keyword.put(previous_repo_config, :migration_default_prefix, prefix)
    )

    TestRepo.query!(~s|CREATE SCHEMA IF NOT EXISTS "#{prefix}"|)

    TestRepo.query!("""
    CREATE TABLE "#{prefix}"."attesto_refresh_tokens" (
      id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
      token_hash varchar(255) NOT NULL UNIQUE,
      family_id varchar(255) NOT NULL,
      generation integer NOT NULL,
      client_id varchar(255) NOT NULL,
      subject varchar(255) NOT NULL,
      scope varchar(255)[] NOT NULL,
      resource varchar(255)[] NOT NULL,
      claims jsonb NOT NULL,
      family_revoked boolean NOT NULL DEFAULT false,
      expires_at timestamp(0) without time zone NOT NULL
    )
    """)

    expires_at = DateTime.utc_now() |> DateTime.add(3600, :second) |> DateTime.truncate(:second)

    TestRepo.query!(
      """
      INSERT INTO "#{prefix}"."attesto_refresh_tokens"
        (token_hash, family_id, generation, client_id, subject, scope, resource, claims, family_revoked, expires_at)
      VALUES
        ('hash-rev-default', 'fam-revoked-default', 0, 'c-1', 's-1', ARRAY['openid'], ARRAY[]::varchar[], '{}', true, $1)
      """,
      [expires_at]
    )

    # Generate with prefix: nil
    Migration.run([
      "--repo",
      inspect(TestRepo),
      "--migrations-path",
      migrations_dir(tmp_dir),
      "--upgrade",
      "3.0"
    ])

    [migration_file] =
      Path.wildcard(Path.join(migrations_dir(tmp_dir), "*_upgrade_attesto_phoenix_to_3_0.exs"))

    migration =
      compile_migration(
        migration_file,
        UpgradeAttestoPhoenixTo30
      )

    version = next_migration_version()

    # Run without migrator prefix: option (inherits repo migration_default_prefix)
    assert :ok = Ecto.Migrator.up(TestRepo, version, migration, log: false)

    # The combined upgrade must also inherit the repo prefix, and an existing
    # TEXT column can be widened again without error or data loss.
    assert_upgrade_34_ciba_prefix(tmp_dir, prefix, "text", [])

    # Target schema has the tombstone
    %{rows: rows} =
      TestRepo.query!(~s|SELECT family_id FROM "#{prefix}"."attesto_refresh_family_revocations"|)

    assert rows == [["fam-revoked-default"]]

    # Public was never written to
    assert %{rows: []} =
             TestRepo.query!(
               "SELECT 1 FROM public.attesto_refresh_family_revocations WHERE family_id = 'fam-revoked-default'"
             )

    # Down cleanly
    assert :ok = Ecto.Migrator.down(TestRepo, version, migration, log: false)

    assert %{rows: [[nil]]} =
             TestRepo.query!("SELECT to_regclass($1)", ["#{prefix}.attesto_refresh_family_revocations"])
  end
end
