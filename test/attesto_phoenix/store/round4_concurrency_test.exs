defmodule AttestoPhoenix.Store.Round4ConcurrencyTest do
  use ExUnit.Case, async: false

  alias AttestoPhoenix.AuthorizationServer.DeviceAuthorization
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.OAuthError
  alias AttestoPhoenix.Revocation
  alias AttestoPhoenix.Schema.Authorization
  alias AttestoPhoenix.Schema.DeviceCode
  alias AttestoPhoenix.Schema.RefreshFamilyRevocation
  alias AttestoPhoenix.Schema.RefreshToken
  alias AttestoPhoenix.Store.EctoCodeStore
  alias AttestoPhoenix.Store.EctoDeviceCodeStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias AttestoPhoenix.Store.Sweeper

  @moduletag :ecto
  # Waits only bound a hang. They are long because a loaded machine can stall a
  # step for several seconds.
  @moduletag timeout: 180_000

  # A separate ordinary pool: sharing an SQL Sandbox owner serializes every
  # operation on one connection and cannot exercise a PostgreSQL deadlock.
  defmodule Repo do
    use Ecto.Repo, otp_app: :attesto_phoenix, adapter: Ecto.Adapters.Postgres
  end

  defmodule GateRepo do
    alias AttestoPhoenix.Store.Round4ConcurrencyTest.Repo

    for {name, arity} <- [
          transaction: 1,
          transaction: 2,
          checkout: 1,
          query!: 3,
          all: 2,
          one: 2,
          exists?: 2,
          insert: 2,
          insert!: 2,
          update: 2,
          rollback: 1,
          update_all: 3,
          delete_all: 2,
          insert_all: 3,
          in_transaction?: 0
        ] do
      args = Macro.generate_arguments(arity, __MODULE__)

      def unquote(name)(unquote_splicing(args)) do
        args = unquote(args)
        hook = Application.get_env(__MODULE__, :hook, fn _, _, _, result -> result end)
        hook.(:before, unquote(name), args, nil)
        result = apply(Repo, unquote(name), args)
        hook.(:after, unquote(name), args, result)
      end
    end
  end

  defmodule Keystore do
    def signing_pem, do: "unused"
    def verification_pems, do: []
  end

  setup do
    opts =
      AttestoPhoenix.TestRepo.config()
      |> Keyword.put(:pool, DBConnection.ConnectionPool)
      |> Keyword.put(:pool_size, 5)
      |> Keyword.put(:name, Repo)

    start_supervised!({Repo, opts})
    prefix = "round4_#{System.system_time(:microsecond)}"
    Repo.query!("CREATE SCHEMA #{prefix}")
    tables = Repo.query!("SELECT tablename FROM pg_tables WHERE schemaname = 'public'").rows

    for [table] <- tables, table != "schema_migrations" do
      Repo.query!(~s|CREATE TABLE "#{prefix}"."#{table}" (LIKE public."#{table}" INCLUDING ALL)|)
    end

    config =
      Config.new(
        issuer: "https://issuer.example",
        audience: "https://api.example",
        keystore: Keystore,
        repo: GateRepo,
        schema_prefix: prefix,
        code_store: EctoCodeStore,
        refresh_store: EctoRefreshStore,
        sweep_interval_ms: 600_000,
        load_client: fn _ -> {:error, :not_found} end,
        verify_dummy_client_secret: fn _secret -> false end,
        verify_client_secret: fn _, _ -> false end,
        load_principal: fn _ -> {:error, :not_found} end
      )

    Sweeper.register_cleanup_worker({GateRepo, prefix}, self())
    on_exit(fn -> Application.delete_env(GateRepo, :hook) end)
    # The pool is supervised until test completion; explicit cleanup runs
    # before it stops, even when an assertion fails.
    {:ok, config: config, prefix: prefix}
  end

  defp with_cleanup(%{prefix: prefix}, work) do
    work.()
  after
    Application.delete_env(GateRepo, :hook)
    Repo.query!("DROP SCHEMA #{prefix} CASCADE")
  end

  defp hook(fun), do: Application.put_env(GateRepo, :hook, fun)

  defp task(config, role, work) do
    Task.async(fn ->
      try do
        Process.put(:round4_role, role)

        Config.with_request_config(config, fn ->
          Repo.checkout(fn ->
            work.()
          end)
        end)
      rescue
        e in Postgrex.Error -> {:postgres, e.postgres.code, e.postgres.pg_code}
      end
    end)
  end

  defp pause(owner, event) do
    %{rows: [[backend]]} = Repo.query!("SELECT pg_backend_pid()")
    send(owner, {event, self(), backend})

    receive do
      :continue -> :ok
    after
      40_000 -> raise "gate timed out: #{event}"
    end
  end

  defp wait_for_lock(backend, attempts \\ 2_000)
  defp wait_for_lock(_backend, 0), do: flunk("backend never waited for a PostgreSQL lock")

  defp wait_for_lock(backend, attempts) do
    case Repo.query!("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", [backend]).rows do
      [["Lock"]] ->
        :ok

      _ ->
        Process.sleep(10)
        wait_for_lock(backend, attempts - 1)
    end
  end

  defp refresh(prefix, family, successor, subject \\ "subject") do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    Repo.insert!(
      %RefreshToken{
        token_hash: "hash-#{family}",
        family_id: family,
        subject: subject,
        client_id: "client",
        consumed: true,
        consumed_at: DateTime.add(now, -120),
        expires_at: DateTime.add(now, 600),
        successor: successor
      },
      prefix: prefix
    )
  end

  defp modern do
    %{"v" => 2, "ciphertext" => "expired", "retry_until" => 1, "child_hash" => "child"}
  end

  defp source(%Ecto.Query{from: %{source: {table, _}}}), do: table
  defp source(_), do: nil

  test "cluster sweep holds no refresh locks at the code table and skips codes a revocation has locked", ctx do
    with_cleanup(ctx, fn ->
      refresh(ctx.prefix, "family", modern())
      now = DateTime.utc_now() |> DateTime.truncate(:second)

      Repo.insert!(
        %Authorization{
          code_hash: "code",
          client_id: "client",
          subject: "subject",
          redirect_uri: "https://rp.example/cb",
          inserted_at: now,
          expires_at: DateTime.add(now, -60)
        },
        prefix: ctx.prefix
      )

      owner = self()

      hook(fn phase, operation, args, result ->
        role = Process.get(:round4_role, :sweeper)

        if operation == :delete_all and source(hd(args)) == "attesto_authorization_codes" do
          case {role, phase} do
            {:sweeper, :before} -> pause(owner, :sweep_at_codes)
            {:revoker, :after} -> pause(owner, :revoker_has_codes)
            _ -> :ok
          end
        end

        result
      end)

      sweeper = start_supervised!({Sweeper, config: ctx.config, name: nil, cluster_lock: {:advisory, 721_001}})
      sweep = Task.async(fn -> Sweeper.sweep_now(sweeper) end)
      assert_receive {:sweep_at_codes, sweep_pid, sweep_backend}, 20_000

      revoke =
        task(ctx.config, :revoker, fn ->
          Repo.transaction(fn -> Revocation.revoke_subject(ctx.config, "subject") end)
        end)

      assert_receive {:revoker_has_codes, revoke_pid, revoke_backend}, 20_000
      refute sweep_backend == revoke_backend
      send(sweep_pid, :continue)
      # The revocation still holds the code row here.
      assert %{"attesto_authorization_codes" => 0} = Task.await(sweep, 40_000)
      send(revoke_pid, :continue)
      assert {:ok, {:ok, _}} = Task.await(revoke, 40_000)
    end)
  end

  test "overlapping family revocations sort opposite database result orders", ctx do
    with_cleanup(ctx, fn ->
      refresh(ctx.prefix, "a", nil)
      refresh(ctx.prefix, "z", nil)
      owner = self()

      hook(fn phase, operation, args, result ->
        role = Process.get(:round4_role)

        cond do
          phase == :after and operation == :all and is_list(result) and Enum.sort(result) == ["a", "z"] ->
            if role == :a, do: ["a", "z"], else: ["z", "a"]

          operation == :query! and String.contains?(hd(args), "pg_advisory_xact_lock") ->
            if phase == :before and role == :b and not Process.get(:announced, false) do
              Process.put(:announced, true)
              pause(owner, :b_attempt)
            end

            if phase == :after and not Process.get(:first_lock, false) do
              Process.put(:first_lock, true)
              pause(owner, if(role == :a, do: :a_locked, else: :b_locked))
            end

            result

          true ->
            result
        end
      end)

      a =
        task(ctx.config, :a, fn -> Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end) end)

      assert_receive {:a_locked, a_pid, a_backend}, 20_000

      b =
        task(ctx.config, :b, fn -> Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end) end)

      assert_receive {:b_attempt, b_pid, b_backend}, 20_000
      refute a_backend == b_backend
      send(b_pid, :continue)
      # Old code locks z; fixed code waits for a. Either observation is a
      # real database barrier, not a timing assumption about task scheduling.
      await_b(b_backend)
      send(a_pid, :continue)
      send(b_pid, :continue)
      assert {:ok, {:ok, 2}} = Task.await(a, 40_000)
      assert {:ok, {:ok, 2}} = Task.await(b, 40_000)
    end)
  end

  defp await_b(backend, attempts \\ 2_000)
  defp await_b(_backend, 0), do: flunk("second revoker did not acquire or wait for a lock")

  defp await_b(backend, attempts) do
    receive do
      {:b_locked, _pid, ^backend} -> :ok
    after
      10 ->
        case Repo.query!("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", [backend]).rows do
          [["Lock"]] -> :ok
          _ -> await_b(backend, attempts - 1)
        end
    end
  end

  test "sweep_once rolls back with the caller transaction", ctx do
    with_cleanup(ctx, fn ->
      refresh(ctx.prefix, "family", modern())
      now = DateTime.utc_now() |> DateTime.truncate(:second)

      Repo.insert!(
        %Authorization{
          code_hash: "code",
          client_id: "client",
          subject: "subject",
          redirect_uri: "https://rp.example/cb",
          inserted_at: now,
          expires_at: DateTime.add(now, -60)
        },
        prefix: ctx.prefix
      )

      assert {:error, :undo} =
               Repo.transaction(fn ->
                 assert Sweeper.sweep_once(ctx.config, now)["attesto_authorization_codes"] == 1
                 Repo.rollback(:undo)
               end)

      assert Repo.get_by!(Authorization, [code_hash: "code"], prefix: ctx.prefix)
      assert Repo.get_by!(RefreshToken, [family_id: "family"], prefix: ctx.prefix).successor == modern()
    end)
  end

  test "a grace retry waits for revocation and rechecks the family", ctx do
    with_cleanup(ctx, fn ->
      Config.with_request_config(ctx.config, fn ->
        assert {:ok, issued} =
                 Attesto.RefreshToken.issue(
                   EctoRefreshStore,
                   %{
                     subject: "subject",
                     client_id: "client",
                     issuer: ctx.config.issuer,
                     scope: [],
                     resource: [],
                     claims: %{}
                   },
                   issuer: ctx.config.issuer
                 )

        assert {:ok, _child} =
                 Attesto.RefreshToken.rotate(EctoRefreshStore, issued.token,
                   client_id: "client",
                   issuer: ctx.config.issuer,
                   rotation_grace_seconds: 60
                 )

        owner = self()

        hook(fn phase, operation, args, result ->
          if phase == :after and operation == :query! and Process.get(:round4_role) == :revoker and
               String.contains?(hd(args), "pg_advisory_xact_lock") do
            pause(owner, :revocation_lock)
          end

          result
        end)

        revoke = task(ctx.config, :revoker, fn -> EctoRefreshStore.revoke_family(issued.family_id) end)
        assert_receive {:revocation_lock, revoker, revoke_backend}, 20_000

        retry =
          task(ctx.config, :retry, fn ->
            %{rows: [[backend]]} = Repo.query!("SELECT pg_backend_pid()")
            send(owner, {:retry_backend, backend})

            Attesto.RefreshToken.rotate(EctoRefreshStore, issued.token,
              client_id: "client",
              issuer: ctx.config.issuer,
              rotation_grace_seconds: 60
            )
          end)

        assert_receive {:retry_backend, retry_backend}, 20_000
        refute retry_backend == revoke_backend
        status = wait_for_lock_or_result(retry_backend, retry.ref)
        send(revoker, :continue)
        assert :ok = Task.await(revoke, 20_000)
        assert status == :waiting
        assert {:error, :invalid_grant} = Task.await(retry, 20_000)
      end)
    end)
  end

  defp wait_for_lock_or_result(backend, ref, attempts \\ 2_000)
  defp wait_for_lock_or_result(_backend, _ref, 0), do: flunk("retry neither waited nor completed")

  defp wait_for_lock_or_result(backend, ref, attempts) do
    receive do
      {^ref, result} -> {:finished, result}
    after
      10 ->
        case Repo.query!("SELECT wait_event_type FROM pg_stat_activity WHERE pid = $1", [backend]).rows do
          [["Lock"]] -> :waiting
          _ -> wait_for_lock_or_result(backend, ref, attempts - 1)
        end
    end
  end

  test "the session sweep lock excludes a second sweeper and is released after errors or process death", ctx do
    with_cleanup(ctx, fn ->
      owner = self()

      for failure <- [:raise, :kill] do
        key = 721_002

        hook(fn phase, operation, args, result ->
          if phase == :before and operation == :delete_all and source(hd(args)) == "attesto_authorization_codes" do
            pause(owner, :sweep_locked)
            if failure == :raise, do: raise("injected sweep failure")
          end

          result
        end)

        spec =
          Supervisor.child_spec({Sweeper, config: ctx.config, name: nil, cluster_lock: {:advisory, key}},
            id: {:crashing_sweeper, failure},
            restart: :temporary
          )

        sweeper = start_supervised!(spec)
        monitor = Process.monitor(sweeper)

        caller =
          Task.async(fn ->
            try do
              Sweeper.sweep_now(sweeper)
            catch
              :exit, _ -> :stopped
            end
          end)

        assert_receive {:sweep_locked, ^sweeper, _backend}, 20_000

        other =
          start_supervised!(
            Supervisor.child_spec(
              {Sweeper, config: ctx.config, name: nil, cluster_lock: {:advisory, key}},
              id: {:other_sweeper, failure}
            )
          )

        assert Sweeper.sweep_now(other) == :skipped
        if failure == :raise, do: send(sweeper, :continue), else: Process.exit(sweeper, :kill)
        assert_receive {:DOWN, ^monitor, :process, ^sweeper, _}, 20_000
        assert Task.await(caller) == :stopped
        await_unlock(key)
        stop_supervised({:other_sweeper, failure})
      end
    end)
  end

  defp await_unlock(key, attempts \\ 2_000)
  defp await_unlock(_key, 0), do: flunk("crashed sweep retained its session advisory lock")

  defp await_unlock(key, attempts) do
    case Repo.query!("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND classid = 0 AND objid = $1", [key]).rows do
      [[0]] ->
        :ok

      _ ->
        Process.sleep(10)
        await_unlock(key, attempts - 1)
    end
  end

  # Runs `housekeeping` while a revocation in a host transaction has removed
  # family "a" and has yet to lock family "z", then lets the revocation finish.
  # Waiting for "a" while holding "z" would deadlock.
  defp during_revocation(ctx, housekeeping) do
    owner = self()

    hook(fn phase, operation, args, result ->
      if phase == :after and operation == :delete_all and Process.get(:round4_role) == :revoker and
           source(hd(args)) == "attesto_refresh_tokens" and not Process.get(:first_lock, false) do
        Process.put(:first_lock, true)
        pause(owner, :revoker_locked)
      end

      result
    end)

    revoke =
      task(ctx.config, :revoker, fn ->
        Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end)
      end)

    assert_receive {:revoker_locked, pid, _backend}, 20_000
    result = ctx.config |> task(:housekeeping, housekeeping) |> Task.await(40_000)
    send(pid, :continue)
    assert {:ok, {:ok, 2}} = Task.await(revoke, 40_000)
    result
  end

  test "redaction skips rows a revocation has locked", ctx do
    with_cleanup(ctx, fn ->
      # Opposite heap order to family order, so a scan reaches z before a.
      refresh(ctx.prefix, "z", modern())
      refresh(ctx.prefix, "a", modern())

      assert 1 ==
               during_revocation(ctx, fn ->
                 EctoRefreshStore.redact_expired_successors(GateRepo, DateTime.utc_now(), prefix: ctx.prefix)
               end)
    end)
  end

  test "sweeping expired refresh tokens skips rows a revocation has locked", ctx do
    with_cleanup(ctx, fn ->
      refresh(ctx.prefix, "z", nil)
      refresh(ctx.prefix, "a", nil)
      later = DateTime.add(DateTime.utc_now(), 3600)

      assert %{"attesto_refresh_tokens" => 1} =
               during_revocation(ctx, fn -> Sweeper.sweep_once(ctx.config, later) end)
    end)
  end

  defp refresh_families(prefix, count) do
    now = DateTime.utc_now() |> DateTime.truncate(:second)

    1..count
    |> Enum.map(fn index ->
      family = "family-#{String.pad_leading(to_string(index), 6, "0")}"

      %{
        id: Ecto.UUID.generate(),
        token_hash: "hash-#{family}",
        family_id: family,
        subject: "subject",
        client_id: "client",
        consumed: true,
        consumed_at: DateTime.add(now, -120),
        expires_at: DateTime.add(now, 600),
        successor: modern(),
        inserted_at: now
      }
    end)
    |> Enum.chunk_every(1_000)
    |> Enum.each(&Repo.insert_all(RefreshToken, &1, prefix: prefix))
  end

  defp pause_before_tombstone(owner, :before, :insert, [%RefreshFamilyRevocation{}, _opts], result) do
    if Process.get(:round4_role) == :single, do: pause(owner, :tokens_locked)
    result
  end

  defp pause_before_tombstone(_owner, _phase, _operation, _args, result), do: result

  defp issue_refresh(config) do
    {:ok, issued} =
      Config.with_request_config(config, fn ->
        Attesto.RefreshToken.issue(
          EctoRefreshStore,
          %{subject: "subject", client_id: "client", issuer: config.issuer, scope: [], resource: [], claims: %{}},
          issuer: config.issuer
        )
      end)

    issued
  end

  # An unconsumed parent whose next generation already exists is a broken
  # family, which rotation revokes.
  defp occupy_next_generation(prefix, issued) do
    row = Repo.get_by!(RefreshToken, [token_hash: Attesto.Secret.hash(issued.token)], prefix: prefix)

    Repo.insert!(
      %RefreshToken{
        token_hash: "occupied",
        family_id: row.family_id,
        generation: row.generation + 1,
        subject: row.subject,
        client_id: row.client_id,
        claims: row.claims,
        expires_at: row.expires_at
      },
      prefix: prefix
    )
  end

  defp advisory_locks_held do
    %{rows: [[count]]} =
      Repo.query!("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()")

    count
  end

  # PostgreSQL's shared lock table is sized for the whole server. One entry per
  # family made a large sweep fail, and every sweep after it.
  test "redaction takes no lock-table entry per family", ctx do
    with_cleanup(ctx, fn ->
      refresh_families(ctx.prefix, 1_500)

      assert {:ok, {1_500, 0}} =
               Repo.transaction(fn ->
                 redacted =
                   EctoRefreshStore.redact_expired_successors(GateRepo, DateTime.utc_now(), prefix: ctx.prefix)

                 {redacted, advisory_locks_held()}
               end)
    end)
  end

  test "a large revocation in a host transaction locks tables, not families", ctx do
    with_cleanup(ctx, fn ->
      refresh_families(ctx.prefix, 1_001)
      refresh(ctx.prefix, "other", nil, "other")

      Config.with_request_config(ctx.config, fn ->
        assert {:error, :undo} =
                 Repo.transaction(fn ->
                   assert {:ok, 1_001} = EctoRefreshStore.revoke_families(subject: "subject")
                   assert advisory_locks_held() == 0
                   Repo.rollback(:undo)
                 end)

        assert Repo.aggregate(RefreshToken, :count, prefix: ctx.prefix) == 1_002
        assert Repo.aggregate(RefreshFamilyRevocation, :count, prefix: ctx.prefix) == 0

        assert {:ok, {:ok, 1_001}} =
                 Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end)
      end)

      assert [%{family_id: "other"}] = Repo.all(RefreshToken, prefix: ctx.prefix)
      assert Repo.aggregate(RefreshFamilyRevocation, :count, prefix: ctx.prefix) == 1_001
    end)
  end

  test "a rotation waits for a large revocation and finds its family revoked", ctx do
    with_cleanup(ctx, fn ->
      refresh_families(ctx.prefix, 1_001)

      issued = issue_refresh(ctx.config)

      owner = self()

      hook(fn phase, operation, args, result ->
        case {Process.get(:round4_role), phase, operation} do
          {:revoker, :after, :query!} ->
            if String.starts_with?(hd(args), "LOCK TABLE"), do: pause(owner, :tables_locked)

          {:rotator, :before, :query!} ->
            %{rows: [[backend]]} = Repo.query!("SELECT pg_backend_pid()")
            send(owner, {:rotator_backend, backend})

          _other ->
            :ok
        end

        result
      end)

      revoke =
        task(ctx.config, :revoker, fn ->
          Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end)
        end)

      assert_receive {:tables_locked, revoker, _backend}, 20_000

      rotate =
        task(ctx.config, :rotator, fn ->
          Attesto.RefreshToken.rotate(EctoRefreshStore, issued.token, client_id: "client", issuer: ctx.config.issuer)
        end)

      assert_receive {:rotator_backend, rotator_backend}, 20_000
      status = wait_for_lock_or_result(rotator_backend, rotate.ref)
      send(revoker, :continue)
      assert {:ok, {:ok, 1_002}} = Task.await(revoke, 40_000)
      assert status == :waiting
      assert {:error, :grant_revoked} = Task.await(rotate, 40_000)
      assert Repo.aggregate(RefreshToken, :count, prefix: ctx.prefix) == 0
    end)
  end

  test "a large revocation does not deadlock with a rotation that revokes its family", ctx do
    assert_no_deadlock(ctx, fn issued ->
      Attesto.RefreshToken.rotate(EctoRefreshStore, issued.token, client_id: "client", issuer: ctx.config.issuer)
    end)
  end

  test "a large revocation does not deadlock with a single family revocation", ctx do
    assert_no_deadlock(ctx, fn issued -> EctoRefreshStore.revoke_family(issued.family_id) end)
  end

  # Every path must lock the token table before the revocation table. `work`
  # stops just before it writes its tombstone, holding its token rows, while the
  # large revocation queues behind it.
  defp assert_no_deadlock(ctx, work) do
    with_cleanup(ctx, fn ->
      refresh_families(ctx.prefix, 1_001)
      issued = issue_refresh(ctx.config)
      occupy_next_generation(ctx.prefix, issued)
      owner = self()

      hook(&pause_before_tombstone(owner, &1, &2, &3, &4))

      single = task(ctx.config, :single, fn -> work.(issued) end)
      assert_receive {:tokens_locked, single_pid, _backend}, 20_000

      revoke =
        task(ctx.config, :revoker, fn ->
          %{rows: [[backend]]} = Repo.query!("SELECT pg_backend_pid()")
          send(owner, {:revoker_backend, backend})
          Repo.transaction(fn -> EctoRefreshStore.revoke_families(subject: "subject") end)
        end)

      assert_receive {:revoker_backend, backend}, 20_000
      wait_for_lock(backend)
      send(single_pid, :continue)

      refute match?({:postgres, _code, _pg_code}, Task.await(single, 40_000))
      assert {:ok, {:ok, 1_001}} = Task.await(revoke, 40_000)
      assert Repo.aggregate(RefreshToken, :count, prefix: ctx.prefix) == 0
      assert Repo.aggregate(RefreshFamilyRevocation, :count, prefix: ctx.prefix) == 1_002
    end)
  end

  test "concurrent device authorization requests cannot exceed the pending cap", ctx do
    with_cleanup(ctx, fn ->
      config = %{
        ctx.config
        | device_code_store: EctoDeviceCodeStore,
          device_authorization: [enabled: true, code_ttl_seconds: 600, user_code_length: 8, poll_interval_seconds: 5],
          scopes_supported: ["read"],
          client_id: & &1.id,
          device_code_max_entries_per_client: 1
      }

      owner = self()

      hook(fn phase, operation, args, result ->
        case {Process.get(:round4_role), phase, operation} do
          {:first, :after, :one} ->
            if match?(%Ecto.Query{from: %{source: {"attesto_device_codes", _}}}, hd(args)), do: pause(owner, :counted)

          {:second, :before, :transaction} ->
            %{rows: [[backend]]} = Repo.query!("SELECT pg_backend_pid()")
            send(owner, {:second_backend, backend})

          _other ->
            :ok
        end

        result
      end)

      request = %DeviceAuthorization.Request{
        client: %{id: "client"},
        client_auth_method: :client_secret_basic,
        params: %{"scope" => "read"},
        dpop_input: %{}
      }

      first = task(config, :first, fn -> DeviceAuthorization.request(config, request) end)
      assert_receive {:counted, pid, _backend}, 20_000
      second = task(config, :second, fn -> DeviceAuthorization.request(config, request) end)
      assert_receive {:second_backend, second_backend}, 20_000
      status = wait_for_lock_or_result(second_backend, second.ref)
      send(pid, :continue)

      assert {:ok, _issued} = Task.await(first, 40_000)
      assert status == :waiting
      assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}} = Task.await(second, 40_000)
      assert Repo.aggregate(DeviceCode, :count, prefix: ctx.prefix) == 1
    end)
  end

  test "subject revocation racing in-flight code redemption revokes both the minted refresh family and access token",
       ctx do
    with_cleanup(ctx, fn ->
      now = System.system_time(:second)
      {:ok, verifier} = {:ok, "the-quick-brown-fox-jumps-over_the.lazy~dog-0123"}
      {:ok, challenge} = Attesto.PKCE.challenge(verifier)

      code =
        Config.with_request_config(ctx.config, fn ->
          {:ok, issued} =
            Attesto.AuthorizationCode.issue(EctoCodeStore, %{
              client_id: "client",
              redirect_uri: "https://app.example/cb",
              code_challenge: challenge,
              subject: "subject",
              scope: ["openid", "offline_access"]
            })

          issued
        end)

      code_hash = Attesto.Secret.hash(code)
      owner = self()

      redeemer =
        task(ctx.config, :redeemer, fn ->
          {:ok, grant} =
            Attesto.AuthorizationCode.redeem(EctoCodeStore, code, %{
              client_id: "client",
              redirect_uri: "https://app.example/cb",
              code_verifier: verifier
            })

          :ok = EctoCodeStore.record_access_token_for_code(code_hash, "jti-in-flight", now + 600)
          pause(owner, :before_refresh_insert)

          Attesto.AuthorizationCode.issue_refresh_and_finalize(
            EctoCodeStore,
            code,
            grant,
            EctoRefreshStore,
            %{subject: grant.subject, client_id: grant.client_id, scope: grant.scope, resource: []},
            now: now
          )
        end)

      assert_receive {:before_refresh_insert, pid, _backend}, 20_000

      revoker =
        task(ctx.config, :revoker, fn ->
          Revocation.revoke_subject(ctx.config, "subject")
        end)

      assert {:ok, %{codes: 0, refresh_families: 0}} =
               Task.await(revoker, 40_000)
               |> then(fn {:ok, map} -> {:ok, Map.take(map, [:codes, :refresh_families])} end)

      send(pid, :continue)
      assert {:ok, %{token: refresh_token, family_id: family_id}} = Task.await(redeemer, 40_000)

      Config.with_request_config(ctx.config, fn ->
        assert EctoCodeStore.access_token_revoked?("jti-in-flight")
        assert :error = EctoRefreshStore.get(Attesto.Secret.hash(refresh_token))

        assert %RefreshFamilyRevocation{} =
                 Repo.get_by(RefreshFamilyRevocation, [family_id: family_id], prefix: ctx.prefix)
      end)
    end)
  end
end
