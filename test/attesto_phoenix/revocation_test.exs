defmodule AttestoPhoenix.RevocationTest do
  @moduledoc """
  Criteria-based revocation against PostgreSQL: the Ecto code store's
  `delete_unconsumed/1`, the Ecto refresh store's `revoke_families/1`, and the
  `AttestoPhoenix.Revocation` facade over both.
  """

  use AttestoPhoenix.DataCase, async: false

  alias Attesto.PreAuthorizedCodeStore.ETS
  alias AttestoPhoenix.AuthorizationServer.Token
  alias AttestoPhoenix.AuthorizationServer.Token.Request
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.OAuthError
  alias AttestoPhoenix.Revocation
  alias AttestoPhoenix.Schema.RefreshFamilyRevocation
  alias AttestoPhoenix.Schema.RefreshToken, as: RefreshTokenSchema
  alias AttestoPhoenix.Store.EctoCIBAStore
  alias AttestoPhoenix.Store.EctoCodeStore
  alias AttestoPhoenix.Store.EctoDeviceCodeStore
  alias AttestoPhoenix.Store.EctoRefreshStore
  alias AttestoPhoenix.Store.Sweeper

  @moduletag :ecto

  @signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

  defmodule Keystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem, do: "revocation-test"

    @impl true
    def verification_pems, do: [signing_pem()]
  end

  defmodule SigningKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem do
      :persistent_term.get({__MODULE__, :signing_pem})
    end

    @impl true
    def verification_pems, do: [signing_pem()]
  end

  defmodule CodeStoreWithoutCriteria do
    @moduledoc false
    def put(_entry), do: :ok
    def take(_hash), do: :error
  end

  setup do
    previous_otp_app = Application.get_env(:attesto_phoenix, :otp_app, :missing)
    previous_config = Application.get_env(__MODULE__, Config, :missing)

    Application.put_env(:attesto_phoenix, :otp_app, __MODULE__)
    Application.put_env(__MODULE__, Config, config())
    :ok = Sweeper.register_cleanup_worker({TestRepo, nil}, self())

    on_exit(fn ->
      case previous_otp_app do
        :missing -> Application.delete_env(:attesto_phoenix, :otp_app)
        value -> Application.put_env(:attesto_phoenix, :otp_app, value)
      end

      case previous_config do
        :missing -> Application.delete_env(__MODULE__, Config)
        value -> Application.put_env(__MODULE__, Config, value)
      end
    end)

    # Two subjects, two clients, three sessions; one code and one refresh
    # family per grant.
    for {name, subject, client_id, sid} <- [
          {"u1-a", "usr_1", "client_a", "s1"},
          {"u1-b", "usr_1", "client_b", "s2"},
          {"u2-a", "usr_2", "client_a", "s3"}
        ] do
      :ok = EctoCodeStore.put(code(name, subject, client_id, sid))
      :ok = EctoRefreshStore.insert(refresh(name, subject, client_id, sid))
    end

    :ok
  end

  defp config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://resource.example",
          keystore: Keystore,
          repo: TestRepo,
          code_store: EctoCodeStore,
          refresh_store: EctoRefreshStore,
          sweep_interval_ms: 60_000,
          load_client: fn _ -> {:error, :not_found} end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _, _ -> false end,
          load_principal: fn _ -> {:error, :not_found} end
        ],
        overrides
      )
    )
  end

  defp code(name, subject, client_id, sid) do
    %{
      code_hash: "code-" <> name,
      data: %{
        client_id: client_id,
        subject: subject,
        scope: ["openid"],
        resource: [],
        redirect_uri: "https://rp.example/cb",
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        dpop_jkt: nil,
        family_id: "code-fam-" <> name,
        claims: %{"sid" => sid}
      },
      expires_at: System.system_time(:second) + 600
    }
  end

  defp refresh(name, subject, client_id, sid, generation \\ 0) do
    %{
      token_hash: "refresh-#{name}-#{generation}",
      family_id: "fam-" <> name,
      generation: generation,
      data: %{
        subject: subject,
        scope: ["openid"],
        resource: [],
        acr: nil,
        auth_time: nil,
        client_id: client_id,
        dpop_jkt: nil,
        claims: %{Token.refresh_session_id_claim() => sid}
      },
      expires_at: 1_900_000_100,
      consumed: false
    }
  end

  # The shared test database can hold tombstones other suites committed, so
  # only this file's families are compared.
  defp revoked_test_families do
    RefreshFamilyRevocation
    |> TestRepo.all()
    |> Enum.map(& &1.family_id)
    |> Enum.filter(&String.starts_with?(&1, "fam-u"))
    |> Enum.sort()
  end

  defp code_present?(name), do: match?({:ok, _}, EctoCodeStore.read("code-" <> name))
  defp refresh_present?(name), do: match?({:ok, _}, EctoRefreshStore.get("refresh-#{name}-0"))

  describe "EctoCodeStore.delete_unconsumed/1" do
    test "deletes the matching unredeemed codes" do
      assert {:ok, 2} = EctoCodeStore.delete_unclaimed(subject: "usr_1")

      refute code_present?("u1-a")
      refute code_present?("u1-b")
      assert code_present?("u2-a")
      assert :error = EctoCodeStore.claim("code-u1-a")
    end

    test "criteria are ANDed and sid is matched inside the claims column" do
      assert {:ok, 1} = EctoCodeStore.delete_unclaimed(subject: "usr_1", client_id: "client_a")
      assert {:ok, 1} = EctoCodeStore.delete_unclaimed(sid: "s3")
      assert {:ok, 0} = EctoCodeStore.delete_unclaimed(sid: "s1")
      assert {:ok, 0} = EctoCodeStore.delete_unclaimed(sid: "s2", sid_claim: "other")
      assert code_present?("u1-b")
    end

    test "a redeemed code is kept, with its reuse marker" do
      assert :ok = EctoCodeStore.claim("code-u1-a")
      assert {:ok, _} = EctoCodeStore.finish("code-u1-a", %{family_id: nil, subject: "usr_1", replay_retain_until: nil})

      assert {:ok, 1} = EctoCodeStore.delete_unclaimed(subject: "usr_1")
      assert {:ok, %{state: :redeemed}} = EctoCodeStore.read("code-u1-a")
    end

    test "a value PostgreSQL cannot bind as text matches nothing" do
      assert {:ok, 0} = EctoCodeStore.delete_unclaimed(subject: "usr_1" <> <<0>>)
      assert code_present?("u1-a")
    end

    test "empty criteria are refused" do
      assert_raise ArgumentError, fn -> EctoCodeStore.delete_unclaimed([]) end
      assert code_present?("u1-a")
    end
  end

  describe "EctoRefreshStore.revoke_families/1" do
    test "revokes every matching family and records the sticky marker" do
      :ok = EctoRefreshStore.insert(refresh("u1-a", "usr_1", "client_a", "s1", 1))

      assert {:ok, 2} = EctoRefreshStore.revoke_families(subject: "usr_1")

      refute refresh_present?("u1-a")
      refute refresh_present?("u1-b")
      assert refresh_present?("u2-a")

      assert revoked_test_families() == ["fam-u1-a", "fam-u1-b"]

      assert {:error, :family_revoked} = EctoRefreshStore.insert(refresh("u1-a", "usr_1", "client_a", "s1", 2))
    end

    test "criteria are ANDed and sid_claim names where the session is recorded" do
      assert {:ok, 0} = EctoRefreshStore.revoke_families(sid: "s3")
      assert {:ok, 1} = EctoRefreshStore.revoke_families(sid: "s3", sid_claim: Token.refresh_session_id_claim())
      assert {:ok, 1} = EctoRefreshStore.revoke_families(subject: "usr_1", client_id: "client_b")
      assert refresh_present?("u1-a")
    end

    test "empty criteria are refused" do
      assert_raise ArgumentError, fn -> EctoRefreshStore.revoke_families([]) end
      assert refresh_present?("u1-a")
    end
  end

  describe "AttestoPhoenix.Revocation" do
    test "revoke_subject/2 removes the subject's codes and families across clients" do
      assert {:ok, %{codes: 2, refresh_families: 2}} = Revocation.revoke_subject(config(), "usr_1")

      refute code_present?("u1-a")
      refute refresh_present?("u1-b")
      assert code_present?("u2-a")
      assert refresh_present?("u2-a")
    end

    test "revoke_client/2 removes the client's codes and families across subjects" do
      assert {:ok, %{codes: 2, refresh_families: 2}} = Revocation.revoke_client(config(), "client_a")

      assert code_present?("u1-b")
      assert refresh_present?("u1-b")
    end

    test "revoke_session/2 finds the session in both stores, which record it under different keys" do
      assert {:ok, %{codes: 1, refresh_families: 1}} = Revocation.revoke_session(config(), "s2")

      refute code_present?("u1-b")
      refute refresh_present?("u1-b")
      assert code_present?("u1-a")
      assert refresh_present?("u1-a")
    end

    test "inside the host's transaction, a rollback restores everything" do
      assert {:error, :host_failure} =
               TestRepo.transaction(fn ->
                 assert {:ok, %{codes: 2, refresh_families: 2}} = Revocation.revoke_subject(config(), "usr_1")
                 TestRepo.rollback(:host_failure)
               end)

      assert code_present?("u1-a")
      assert refresh_present?("u1-a")
      assert revoked_test_families() == []
      assert :ok = EctoRefreshStore.insert(refresh("u1-a", "usr_1", "client_a", "s1", 1))
    end

    test "an unconfigured store contributes zero" do
      assert {:ok, %{codes: 2, refresh_families: 0}} =
               Revocation.revoke_subject(config(refresh_store: nil), "usr_1")
    end

    test "a store without the callback raises before anything is reported revoked" do
      assert_raise ArgumentError, ~r/:code_store .* does not implement delete_unclaimed\/1/, fn ->
        Revocation.revoke_subject(config(code_store: CodeStoreWithoutCriteria), "usr_1")
      end

      assert refresh_present?("u1-a")
    end

    test "invalid criteria raise before either store is touched" do
      assert_raise ArgumentError, fn -> Revocation.revoke_subject(config(), "") end
      assert_raise ArgumentError, fn -> Revocation.revoke(config(), []) end
      assert code_present?("u1-a")
    end

    test "a later store without delete_unconsumed/1 raises before code_store deletes anything" do
      assert_raise ArgumentError, ~r/:device_code_store .* does not implement delete_unconsumed\/1/, fn ->
        Revocation.revoke_subject(config(device_code_store: CodeStoreWithoutCriteria), "usr_1")
      end

      assert code_present?("u1-a")
      assert refresh_present?("u1-a")
    end

    test "revokes unconsumed device codes, CIBA requests, and pre-authorized codes" do
      start_supervised!(ETS)
      now = System.system_time(:second)

      :ok =
        EctoDeviceCodeStore.put(%{
          device_code_hash: "dc-u1",
          user_code: "BCDFGHJK",
          status: :pending,
          expires_at: now + 600,
          data: %{client_id: "client_a", scope: ["openid"], resource: [], dpop_jkt: nil}
        })

      {:ok, _} = EctoDeviceCodeStore.approve("BCDFGHJK", %{subject: "usr_1"}, %{now: now})

      :ok =
        EctoCIBAStore.put(%{
          auth_req_id_hash: "ciba-u1",
          status: :pending,
          interval: 0,
          expires_at: now + 600,
          data: %{
            acr_values: [],
            binding_message: nil,
            client_id: "client_a",
            client_notification_token: nil,
            delivery_mode: :poll,
            dpop_jkt: nil,
            resource: [],
            scope: ["openid"],
            subject: "usr_1"
          }
        })

      {:ok, _} = EctoCIBAStore.approve("ciba-u1", %{subject: "usr_1"}, %{now: now})

      :ok =
        ETS.put(%{
          code_hash: "pac-u1",
          expires_at: now + 600,
          data: %{client_id: "client_a", subject: "usr_1", credential_configuration_ids: ["id"]}
        })

      cfg =
        config(
          device_code_store: EctoDeviceCodeStore,
          ciba_store: EctoCIBAStore,
          pre_authorized_code_store: ETS
        )

      assert {:ok,
              %{
                codes: 2,
                device_codes: 1,
                ciba_requests: 1,
                pre_authorized_codes: 1,
                refresh_families: 2
              }} = Revocation.revoke_subject(cfg, "usr_1")

      assert :error = EctoDeviceCodeStore.consume("dc-u1", %{now: now})
      assert :error = EctoCIBAStore.consume("ciba-u1", %{now: now})
      assert :error = ETS.take("pac-u1")
    end

    test "revokes approved device codes and CIBA requests by :sid in Ecto", _ctx do
      now = System.system_time(:second)

      :ok =
        EctoDeviceCodeStore.put(%{
          device_code_hash: "dc-sid1",
          user_code: "BCDFGHJM",
          status: :pending,
          expires_at: now + 600,
          data: %{client_id: "client_a", scope: ["openid"], resource: [], dpop_jkt: nil}
        })

      {:ok, _} =
        EctoDeviceCodeStore.approve("BCDFGHJM", %{subject: "usr_1", granted_claims: %{"sid" => "sid-1"}}, %{now: now})

      :ok =
        EctoDeviceCodeStore.put(%{
          device_code_hash: "dc-sid2",
          user_code: "BCDFGHJN",
          status: :pending,
          expires_at: now + 600,
          data: %{client_id: "client_a", scope: ["openid"], resource: [], dpop_jkt: nil}
        })

      {:ok, _} =
        EctoDeviceCodeStore.approve("BCDFGHJN", %{subject: "usr_1", granted_claims: %{"sid" => "sid-2"}}, %{now: now})

      :ok =
        EctoCIBAStore.put(%{
          auth_req_id_hash: "ciba-sid1",
          status: :pending,
          interval: 0,
          expires_at: now + 600,
          data: %{
            acr_values: [],
            binding_message: nil,
            client_id: "client_a",
            client_notification_token: nil,
            delivery_mode: :poll,
            dpop_jkt: nil,
            resource: [],
            scope: ["openid"],
            subject: "usr_1"
          }
        })

      {:ok, _} =
        EctoCIBAStore.approve("ciba-sid1", %{subject: "usr_1", granted_claims: %{"sid" => "sid-1"}}, %{now: now})

      cfg = config(device_code_store: EctoDeviceCodeStore, ciba_store: EctoCIBAStore)

      assert {:ok, %{device_codes: 1, ciba_requests: 1}} =
               Revocation.revoke_session(cfg, "sid-1")
               |> then(fn {:ok, res} -> {:ok, Map.take(res, [:device_codes, :ciba_requests])} end)

      assert :error = EctoDeviceCodeStore.consume("dc-sid1", %{now: now})
      assert {:ok, _} = EctoDeviceCodeStore.consume("dc-sid2", %{now: now})
      assert :error = EctoCIBAStore.consume("ciba-sid1", %{now: now})
    end

    test "concurrent revocation during Ecto device-code redemption leaves no live refresh family" do
      :persistent_term.put({SigningKeystore, :signing_pem}, @signing_pem)
      kind = Attesto.PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      parent = self()
      cfg_ref = :erlang.make_ref()

      cfg =
        config(
          keystore: SigningKeystore,
          principal_kinds: [kind],
          device_code_store: EctoDeviceCodeStore,
          device_authorization: [enabled: true, poll_interval_seconds: 0],
          client_public?: fn c -> Map.get(c, :public?, false) end,
          client_id: fn c -> Map.get(c, :id) end,
          authorize_scope: fn _client, requested -> {:ok, requested} end,
          issue_refresh_token?: fn _client, _scope -> true end,
          build_principal: fn client, subject, scope ->
            if live_cfg = Process.delete({:ecto_revoke_cfg, cfg_ref}) do
              send(parent, {:revoked, Revocation.revoke_subject(live_cfg, "usr_device_race")})
            end

            %{
              kind: "client",
              sub: "oc_" <> to_string(subject),
              scopes: scope,
              claims: %{"client_id" => Map.get(client, :id)}
            }
          end
        )

      {:ok, issued} =
        Config.with_request_config(cfg, fn ->
          Attesto.DeviceCode.issue(EctoDeviceCodeStore, %{client_id: "client_device", scope: ["read"]})
        end)

      :ok =
        Config.with_request_config(cfg, fn ->
          Attesto.DeviceCode.approve(EctoDeviceCodeStore, issued.user_code, %{
            subject: "usr_device_race",
            scope: ["read"]
          })
        end)

      Process.put({:ecto_revoke_cfg, cfg_ref}, cfg)

      req =
        struct!(Request,
          config: cfg,
          client: %{id: "client_device", public?: false},
          client_auth_method: :client_secret_basic,
          grant_type: "urn:ietf:params:oauth:grant-type:device_code",
          params: %{"device_code" => issued.device_code},
          sender_constraint_input: %{
            dpop_proof: nil,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          },
          client_ip: "203.0.113.7",
          request_client_id: "client_device"
        )

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(cfg, req)
      assert_received {:revoked, {:ok, %{refresh_families: 1}}}

      remaining =
        RefreshTokenSchema
        |> TestRepo.all()
        |> Enum.filter(&(&1.subject == "usr_device_race"))

      assert remaining == []
    end

    test "concurrent revocation during Ecto CIBA redemption leaves no live refresh family" do
      :persistent_term.put({SigningKeystore, :signing_pem}, @signing_pem)
      kind = Attesto.PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])
      parent = self()
      cfg_ref = :erlang.make_ref()

      cfg =
        config(
          keystore: SigningKeystore,
          principal_kinds: [kind],
          ciba_store: EctoCIBAStore,
          ciba: [enabled: true, interval_seconds: 0],
          authenticate_ciba_user: fn _req -> {:ok, "usr_ciba_race"} end,
          client_public?: fn c -> Map.get(c, :public?, false) end,
          client_id: fn c -> Map.get(c, :id) end,
          authorize_scope: fn _client, requested -> {:ok, requested} end,
          issue_refresh_token?: fn _client, _scope -> true end,
          build_principal: fn client, subject, scope ->
            if live_cfg = Process.delete({:ecto_revoke_cfg, cfg_ref}) do
              send(parent, {:revoked, Revocation.revoke_subject(live_cfg, "usr_ciba_race")})
            end

            %{
              kind: "client",
              sub: "oc_" <> to_string(subject),
              scopes: scope,
              claims: %{"client_id" => Map.get(client, :id)}
            }
          end
        )

      ciba_req = %Attesto.CIBA.Request{
        client_id: "client_ciba",
        delivery_mode: :poll,
        hint: {:login_hint, "alice@example.com"},
        scope: ["openid"]
      }

      {:ok, issued} =
        Config.with_request_config(cfg, fn ->
          Attesto.CIBA.issue(EctoCIBAStore, ciba_req, %{subject: "usr_ciba_race"})
        end)

      {:ok, _} =
        Config.with_request_config(cfg, fn ->
          Attesto.CIBA.approve(EctoCIBAStore, issued.auth_req_id, %{subject: "usr_ciba_race", scope: ["openid"]})
        end)

      Process.put({:ecto_revoke_cfg, cfg_ref}, cfg)

      req =
        struct!(Request,
          config: cfg,
          client: %{id: "client_ciba", public?: false},
          client_auth_method: :client_secret_basic,
          grant_type: "urn:openid:params:grant-type:ciba",
          params: %{"auth_req_id" => issued.auth_req_id},
          sender_constraint_input: %{
            dpop_proof: nil,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          },
          client_ip: "203.0.113.7",
          request_client_id: "client_ciba"
        )

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(cfg, req)
      assert_received {:revoked, {:ok, %{refresh_families: 1}}}

      remaining =
        RefreshTokenSchema
        |> TestRepo.all()
        |> Enum.filter(&(&1.subject == "usr_ciba_race"))

      assert remaining == []
    end
  end
end
