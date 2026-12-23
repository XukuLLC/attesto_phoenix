defmodule AttestoPhoenix.TelemetryTest do
  @moduledoc """
  Tests for `AttestoPhoenix.Telemetry` endpoint outcome and exception spans.
  """
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.{AuthorizationCode, CodeStore, PrincipalKind, RefreshStore, RefreshToken, Secret}
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.{AuthorizeController, RegistrationController, TokenController}
  alias AttestoPhoenix.DuplicateParameterGuard
  alias AttestoPhoenix.Telemetry
  alias Plug.Conn.WrapperError

  @code_verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @code_challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  @redirect_uri "https://client.example/callback"
  @client_secret "super-secret-client-password-9988"

  defmodule Keystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  defmodule RevokedFamilyRefreshStore do
    @moduledoc false
    @behaviour Attesto.RefreshStore

    @impl true
    def insert(_record), do: :ok

    @impl true
    def get(token_hash) do
      {:ok,
       %{
         token_hash: token_hash,
         family_id: "fam-revoked",
         generation: 0,
         consumed: false,
         consumed_at: nil,
         successor: nil,
         expires_at: System.system_time(:second) + 3600,
         data: %{
           subject: "usr_tel_1",
           scope: ["read"],
           resource: [],
           client_id: "oc_tel-client",
           dpop_jkt: nil,
           acr: nil,
           auth_time: nil,
           claims: %{"urn:attesto:refresh-token:issuer" => "https://issuer.example"}
         }
       }}
    end

    @impl true
    def rotate(_parent_hash, _child, _successor, _opts), do: {:error, :family_revoked}

    @impl true
    def revoke_family(_family_id), do: :ok
  end

  defmodule ExpiredRefreshStore do
    @moduledoc false
    @behaviour Attesto.RefreshStore

    @impl true
    def insert(_record), do: :ok

    @impl true
    def get(token_hash) do
      {:ok,
       %{
         token_hash: token_hash,
         family_id: "fam-expired",
         generation: 0,
         consumed: false,
         consumed_at: nil,
         successor: nil,
         expires_at: System.system_time(:second) - 60,
         data: %{
           subject: "usr_tel_1",
           scope: ["read"],
           resource: [],
           client_id: "oc_tel-client",
           dpop_jkt: nil,
           acr: nil,
           auth_time: nil,
           claims: %{"urn:attesto:refresh-token:issuer" => "https://issuer.example"}
         }
       }}
    end

    @impl true
    def rotate(_parent_hash, _child, _successor, _opts), do: {:error, :expired}

    @impl true
    def revoke_family(_family_id), do: :ok
  end

  def handle_telemetry_event(event, measurements, metadata, owner) do
    send(owner, {:telemetry_event, event, measurements, metadata})
  end

  setup do
    handler_id = "attesto-phoenix-telemetry-test-#{System.unique_integer([:positive])}"
    owner = self()

    :ok =
      :telemetry.attach_many(
        handler_id,
        Telemetry.events(),
        &__MODULE__.handle_telemetry_event/4,
        owner
      )

    on_exit(fn -> :telemetry.detach(handler_id) end)
    :ok
  end

  describe "event catalog and normalization helpers" do
    test "exposes all nine endpoint span events and closed grant catalog" do
      assert Telemetry.events() == [
               [:attesto_phoenix, :token, :start],
               [:attesto_phoenix, :token, :stop],
               [:attesto_phoenix, :token, :exception],
               [:attesto_phoenix, :registration, :start],
               [:attesto_phoenix, :registration, :stop],
               [:attesto_phoenix, :registration, :exception],
               [:attesto_phoenix, :authorization, :start],
               [:attesto_phoenix, :authorization, :stop],
               [:attesto_phoenix, :authorization, :exception]
             ]

      assert "authorization_code" in Telemetry.known_grant_types()
      assert "refresh_token" in Telemetry.known_grant_types()
      assert "client_credentials" in Telemetry.known_grant_types()
    end

    test "normalizes grant_type to the closed set, unknown, or nil" do
      assert Telemetry.normalize_grant_type("authorization_code") == "authorization_code"
      assert Telemetry.normalize_grant_type("refresh_token") == "refresh_token"
      assert Telemetry.normalize_grant_type("urn:example:custom") == "unknown"
      assert Telemetry.normalize_grant_type("") == nil
      assert Telemetry.normalize_grant_type(nil) == nil
      assert Telemetry.normalize_grant_type(123) == nil
    end

    test "sanitizes client_id to bounded printable UTF-8 or nil" do
      assert Telemetry.sanitize_client_id("client-123") == "client-123"

      assert Telemetry.sanitize_client_id("client name=\"quoted\"\\path") ==
               "client name=\"quoted\"\\path"

      assert Telemetry.sanitize_client_id(String.duplicate("a", 256)) == String.duplicate("a", 256)
      assert Telemetry.sanitize_client_id(String.duplicate("a", 257)) == nil
      assert Telemetry.sanitize_client_id("   ") == nil
      assert Telemetry.sanitize_client_id("client\ninjected") == nil
      assert Telemetry.sanitize_client_id("client\r\ninjected") == nil
      assert Telemetry.sanitize_client_id("client\0null") == nil
      assert Telemetry.sanitize_client_id("client\u0085injected") == nil
      assert Telemetry.sanitize_client_id("client\u2028injected") == nil
      assert Telemetry.sanitize_client_id("client\u2029injected") == nil
      assert Telemetry.sanitize_client_id("client\u061Cinjected") == nil
      assert Telemetry.sanitize_client_id("client\u200Einjected") == nil
      assert Telemetry.sanitize_client_id("client\u202Einjected") == nil
      assert Telemetry.sanitize_client_id("client\u2066injected") == nil
      assert Telemetry.sanitize_client_id(<<0xFF, 0xFE>>) == nil
      assert Telemetry.sanitize_client_id("") == nil
      assert Telemetry.sanitize_client_id(nil) == nil
    end

    test "classifies client validation refusals separately from host validation failures" do
      client_conn = conn(:post, "/oauth/token", %{"grant_type" => "client_credentials", "client_id" => "client-1"})
      assert :ok = Telemetry.emit_request_validation_refusal(client_conn, TokenController, :query_on_post)

      {_measurements, client_meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert client_meta == %{
               client_id: "client-1",
               error: "invalid_request",
               grant_type: "client_credentials",
               outcome: :error,
               reason: :query_on_post,
               status: 400
             }

      refute_received {:telemetry_event, [:attesto_phoenix, :token, :exception], _, _}

      host_conn = conn(:post, "/oauth/token", %{"grant_type" => "client_credentials", "client_id" => "client-1"})
      assert :ok = Telemetry.emit_request_validation_refusal(host_conn, TokenController, :missing_body_analysis)

      {_measurements, host_meta} = assert_event([:attesto_phoenix, :token, :exception])

      assert host_meta == %{
               client_id: "client-1",
               error: "invalid_request",
               grant_type: "client_credentials",
               kind: :error,
               outcome: :exception,
               reason: :missing_body_analysis,
               status: 400
             }
    end

    test "drops arbitrary extra keys and normalizes unknown error/reason values on span stop" do
      result =
        Telemetry.span(:authorization, %{}, fn ->
          {:done,
           %{
             outcome: :error,
             disposition: :redirect,
             error: "unauthorized_client",
             reason: :unauthorized_client,
             client_id: "auth-client",
             status: 302,
             access_token: "leaked_access_token",
             request_body: %{"secret" => "nope"}
           }}
        end)

      assert result == :done
      {_sm, start_meta} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, stop_meta} = assert_event([:attesto_phoenix, :authorization, :stop])
      assert start_meta == %{}

      assert stop_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "unauthorized_client",
               reason: :unauthorized_client,
               client_id: "auth-client",
               status: 302
             }

      assert_no_secrets_leaked(stop_meta, ["leaked_access_token", "nope"])
    end
  end

  describe "token endpoint telemetry" do
    test "emits start and stop on successful authorization_code, refresh_token, and client_credentials grants without leaking secrets" do
      host = token_config()

      # 1. authorization_code
      code = issue_authorization_code("oc_tel-client", "usr_tel_1", ["offline_access", "read"])

      code_conn =
        post_token(host, %{
          "grant_type" => "authorization_code",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "code" => code,
          "redirect_uri" => @redirect_uri,
          "code_verifier" => @code_verifier
        })

      assert code_conn.status == 200
      code_body = JSON.decode!(code_conn.resp_body)
      access_token = code_body["access_token"]
      refresh_token = code_body["refresh_token"]

      {start_meas, start_meta} = assert_event([:attesto_phoenix, :token, :start])
      assert is_integer(start_meas.system_time)
      assert is_integer(start_meas.monotonic_time)
      assert start_meta == %{grant_type: "authorization_code"}

      {stop_meas, stop_meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert is_integer(stop_meas.duration) and stop_meas.duration >= 0
      assert is_integer(stop_meas.monotonic_time)

      assert stop_meta == %{
               outcome: :ok,
               grant_type: "authorization_code",
               error: nil,
               reason: nil,
               client_id: "oc_tel-client",
               status: 200
             }

      assert_no_secrets_leaked([start_meta, stop_meta], [
        @client_secret,
        code,
        @code_verifier,
        access_token,
        refresh_token
      ])

      # 2. refresh_token
      refresh_conn =
        post_token(host, %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => refresh_token
        })

      assert refresh_conn.status == 200
      refreshed_body = JSON.decode!(refresh_conn.resp_body)

      {_sm, _smeta} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :ok,
               grant_type: "refresh_token",
               error: nil,
               reason: nil,
               client_id: "oc_tel-client",
               status: 200
             }

      assert_no_secrets_leaked(meta, [
        @client_secret,
        refresh_token,
        refreshed_body["access_token"],
        refreshed_body["refresh_token"]
      ])

      # 3. client_credentials
      cc_conn =
        post_token(host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "scope" => "read"
        })

      assert cc_conn.status == 200
      {_sm, _smeta} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, cc_meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert cc_meta == %{
               outcome: :ok,
               grant_type: "client_credentials",
               error: nil,
               reason: nil,
               client_id: "oc_tel-client",
               status: 200
             }
    end

    test "emits bounded refresh_token failure reasons without leaking the token value" do
      # Unknown refresh token
      unknown_rt = "rt_unknown_secret_value_12345"

      conn =
        post_token(token_config(), %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => unknown_rt
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "refresh_token",
               error: "invalid_grant",
               reason: :refresh_token_unknown,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, [unknown_rt, @client_secret])

      # Expired refresh token
      expired_rt = "rt_expired_secret_value_12345"

      conn =
        post_token(token_config(refresh_store: ExpiredRefreshStore), %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => expired_rt
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "refresh_token",
               error: "invalid_grant",
               reason: :refresh_token_expired,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, [expired_rt, @client_secret])

      # Revoked refresh token
      revoked_rt = "rt_revoked_secret_value_12345"

      conn =
        post_token(token_config(refresh_store: RevokedFamilyRefreshStore), %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => revoked_rt
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "refresh_token",
               error: "invalid_grant",
               reason: :refresh_token_revoked,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, [revoked_rt, @client_secret])

      # Reuse detected (rotate once, then replay original with grace=0)
      store = ensure_started(RefreshStore.ETS)

      {:ok, %{token: first_rt}} =
        RefreshToken.issue(store, %{
          subject: "usr_tel_1",
          scope: ["read"],
          client_id: "oc_tel-client",
          issuer: "https://issuer.example"
        })

      strict_host = token_config(refresh_token_rotation_grace_seconds: 0)

      first_conn =
        post_token(strict_host, %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => first_rt
        })

      assert first_conn.status == 200
      drain_events()

      replay_conn =
        post_token(strict_host, %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => first_rt
        })

      assert replay_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "refresh_token",
               error: "invalid_grant",
               reason: :refresh_token_reuse_detected,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, [first_rt, @client_secret])

      # Client mismatch
      {:ok, %{token: other_rt}} =
        RefreshToken.issue(store, %{
          subject: "usr_tel_1",
          scope: ["read"],
          client_id: "oc_other-client",
          issuer: "https://issuer.example"
        })

      mismatch_conn =
        post_token(strict_host, %{
          "grant_type" => "refresh_token",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "refresh_token" => other_rt
        })

      assert mismatch_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "refresh_token",
               error: "invalid_grant",
               reason: :refresh_token_client_mismatch,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, [other_rt, @client_secret])
    end

    test "emits bounded client authentication failure reasons including HTTP Basic without leaking credentials" do
      host = token_config()

      # Unknown client via POST body
      conn =
        post_token(host, %{
          "grant_type" => "client_credentials",
          "client_id" => "missing-client",
          "client_secret" => "wrong-secret-xyz"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "client_credentials",
               error: "invalid_client",
               reason: :client_unknown,
               client_id: "missing-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, ["wrong-secret-xyz"])

      # Unknown client via HTTP Basic (status 401, userid extracted, password never leaked)
      basic_secret = "basic-password-must-not-leak"
      basic_header = "Basic " <> Base.encode64("basic-missing:" <> basic_secret)

      conn =
        post_token(
          token_config(client_auth_method: fn _ -> :client_secret_basic end),
          %{"grant_type" => "client_credentials"},
          [{"authorization", basic_header}]
        )

      assert conn.status == 401
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "client_credentials",
               error: "invalid_client",
               reason: :client_unknown,
               client_id: "basic-missing",
               status: 401
             }

      assert_no_secrets_leaked(meta, [basic_secret, basic_header])

      # Revoked client
      conn =
        post_token(host, %{
          "grant_type" => "client_credentials",
          "client_id" => "revoked-client",
          "client_secret" => "any-secret"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert meta.error == "invalid_client"
      assert meta.reason == :client_revoked
      assert meta.client_id == "revoked-client"

      # Wrong secret
      conn =
        post_token(host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => "bad-secret-value"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert meta.error == "invalid_client"
      assert meta.reason == :client_secret_invalid
      assert meta.client_id == "oc_tel-client"
      assert_no_secrets_leaked(meta, ["bad-secret-value"])

      # Missing auth
      conn = post_token(host, %{"grant_type" => "client_credentials"})
      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert meta.error == "invalid_client"
      assert meta.reason == :client_auth_required
      assert meta.client_id == nil

      # Oversized client_id sanitized to nil
      huge_id = String.duplicate("x", 300)

      conn =
        post_token(host, %{
          "grant_type" => "client_credentials",
          "client_id" => huge_id,
          "client_secret" => "any"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert meta.client_id == nil
      assert meta.reason == :client_unknown
    end

    test "emits bounded resource, scope, and unknown grant_type failure metadata" do
      # Resource not allowed
      resource_host =
        token_config(
          resource_indicators: [
            allowed_resources: ["https://allowed.example"]
          ]
        )

      conn =
        post_token(resource_host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "scope" => "read",
          "resource" => "https://forbidden.example/secret-path"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "client_credentials",
               error: "invalid_target",
               reason: :resource_not_allowed,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked(meta, ["forbidden.example", "secret-path"])

      # Scope not allowed
      scope_host = token_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)

      conn =
        post_token(scope_host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "scope" => "admin:nuclear"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert meta.error == "invalid_scope"
      assert meta.reason == :scope_not_allowed
      assert_no_secrets_leaked(meta, ["admin:nuclear"])

      # Client not permitted for grant_type (distinct bounded reason from global unsupported_grant_type)
      grant_restricted_host = token_config(client_grant_types: fn _client -> ["authorization_code"] end)

      conn =
        post_token(grant_restricted_host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "scope" => "read"
        })

      assert conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :token, :stop])

      assert meta == %{
               outcome: :error,
               grant_type: "client_credentials",
               error: "unsupported_grant_type",
               reason: :client_grant_type_not_allowed,
               client_id: "oc_tel-client",
               status: 400
             }

      # Unrecognized grant_type normalized to "unknown"
      bogus_grant = "urn:secret:attacker-controlled-grant"

      conn =
        post_token(token_config(), %{
          "grant_type" => bogus_grant,
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret
        })

      assert conn.status == 400
      {_sm, start_meta} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, stop_meta} = assert_event([:attesto_phoenix, :token, :stop])
      assert start_meta == %{grant_type: "unknown"}

      assert stop_meta == %{
               outcome: :error,
               grant_type: "unknown",
               error: "unsupported_grant_type",
               reason: :unsupported_grant_type,
               client_id: "oc_tel-client",
               status: 400
             }

      assert_no_secrets_leaked([start_meta, stop_meta], [bogus_grant])
    end

    test "emits privacy-safe exception telemetry for raise, throw, exit, and duplicate parameters without leaking messages or stacktraces" do
      # 1. RuntimeError with sensitive text in message
      secret_msg = "db error token=tok_leak_001 secret=#{@client_secret}"

      raising_host =
        token_config(
          authorize_scope: fn _client, _requested ->
            raise RuntimeError, secret_msg
          end
        )

      assert_raise RuntimeError, secret_msg, fn ->
        post_token(raising_host, %{
          "grant_type" => "client_credentials",
          "client_id" => "oc_tel-client",
          "client_secret" => @client_secret,
          "scope" => "read"
        })
      end

      {_sm, start_meta} = assert_event([:attesto_phoenix, :token, :start])
      {exc_meas, exc_meta} = assert_event([:attesto_phoenix, :token, :exception])
      refute_received {:telemetry_event, [:attesto_phoenix, :token, :stop], _, _}

      assert start_meta == %{grant_type: "client_credentials"}
      assert is_integer(exc_meas.duration) and exc_meas.duration >= 0

      assert exc_meta == %{
               outcome: :exception,
               kind: :error,
               grant_type: "client_credentials",
               error: "server_error",
               reason: :runtime_error,
               client_id: "oc_tel-client",
               status: 500
             }

      assert_no_secrets_leaked(exc_meta, [secret_msg, "tok_leak_001", @client_secret, "telemetry_test.exs"])

      # 2. Throw with sensitive payload
      throwing_host =
        token_config(
          authorize_scope: fn _client, _requested ->
            throw({:leaked_throw, "secret_throw_token_999"})
          end
        )

      assert catch_throw(
               post_token(throwing_host, %{
                 "grant_type" => "client_credentials",
                 "client_id" => "oc_tel-client",
                 "client_secret" => @client_secret
               })
             ) == {:leaked_throw, "secret_throw_token_999"}

      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, throw_meta} = assert_event([:attesto_phoenix, :token, :exception])

      assert throw_meta == %{
               outcome: :exception,
               kind: :throw,
               grant_type: "client_credentials",
               error: "server_error",
               reason: :throw,
               client_id: "oc_tel-client",
               status: 500
             }

      assert_no_secrets_leaked(throw_meta, ["secret_throw_token_999", "leaked_throw"])

      # 3. Exit with sensitive payload
      exiting_host =
        token_config(
          authorize_scope: fn _client, _requested ->
            exit({:leaked_exit, "secret_exit_token_888"})
          end
        )

      assert catch_exit(
               post_token(exiting_host, %{
                 "grant_type" => "client_credentials",
                 "client_id" => "oc_tel-client",
                 "client_secret" => @client_secret
               })
             ) == {:leaked_exit, "secret_exit_token_888"}

      {_sm, _} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, exit_meta} = assert_event([:attesto_phoenix, :token, :exception])

      assert exit_meta == %{
               outcome: :exception,
               kind: :exit,
               grant_type: "client_credentials",
               error: "server_error",
               reason: :exit,
               client_id: "oc_tel-client",
               status: 500
             }

      assert_no_secrets_leaked(exit_meta, ["secret_exit_token_888", "leaked_exit"])

      # 4. Duplicate parameter refused in TokenController.call/2 via DuplicateParameterGuard
      parser =
        Plug.Parsers.init(
          parsers: [:urlencoded],
          body_reader: {DuplicateParameterGuard, :read_body, []}
        )

      dup_conn =
        :post
        |> conn("/oauth/token", "grant_type=client_credentials&client_id=a&client_id=b")
        |> put_req_header("content-type", "application/x-www-form-urlencoded")
        |> put_private(:attesto_phoenix_config, token_config())
        |> Plug.Parsers.call(parser)

      wrapper =
        assert_raise WrapperError, fn ->
          TokenController.call(dup_conn, :create)
        end

      assert %Plug.BadRequestError{} = wrapper.reason

      {_sm, _start_meta} = assert_event([:attesto_phoenix, :token, :start])
      {_meas, dup_meta} = assert_event([:attesto_phoenix, :token, :stop])
      refute_received {:telemetry_event, [:attesto_phoenix, :token, :exception], _, _}

      assert dup_meta == %{
               outcome: :error,
               grant_type: "client_credentials",
               error: "invalid_request",
               reason: :duplicate_parameter,
               client_id: nil,
               status: 400
             }
    end
  end

  describe "registration endpoint telemetry" do
    test "emits start and stop for create, show, update, delete, error reasons, and HTTP 405 without leaking tokens or secrets" do
      reg_token = "reg_access_token_secret_555"
      reg_token_hash = Secret.hash(reg_token)

      stored_client = %{
        client_id: "reg-client-1",
        redirect_uris: [@redirect_uri],
        token_endpoint_auth_method: "none",
        grant_types: ["authorization_code"],
        response_types: ["code"],
        registration_access_token_hash: reg_token_hash
      }

      cfg =
        registration_config(
          register_client: fn attrs ->
            {:ok, Map.put(attrs, :registration_access_token_hash, reg_token_hash)}
          end,
          update_client: fn _client, attrs -> {:ok, Map.merge(stored_client, attrs)} end,
          unregister_client: fn _client -> :ok end,
          load_client: fn
            "reg-client-1" -> {:ok, stored_client}
            _ -> {:error, :not_found}
          end,
          client_registration_access_token_hash: fn client -> client.registration_access_token_hash end,
          client_registration_metadata: fn client -> client end
        )

      # Create success
      create_conn =
        post_register(cfg, %{
          "client_name" => "Sensitive App Name",
          "redirect_uris" => [@redirect_uri],
          "token_endpoint_auth_method" => "client_secret_basic",
          "grant_types" => ["authorization_code"],
          "response_types" => ["code"]
        })

      assert create_conn.status == 201
      created_body = JSON.decode!(create_conn.resp_body)

      {_sm, start_meta} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, stop_meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert start_meta == %{action: :create}

      assert stop_meta == %{
               action: :create,
               outcome: :ok,
               error: nil,
               reason: nil,
               client_id: created_body["client_id"],
               status: 201
             }

      assert_no_secrets_leaked(stop_meta, [
        created_body["client_secret"],
        "Sensitive App Name",
        @redirect_uri
      ])

      # Invalid redirect URI
      bad_uri_conn =
        post_register(cfg, %{
          "redirect_uris" => ["javascript:alert(1)"],
          "token_endpoint_auth_method" => "none"
        })

      assert bad_uri_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert meta == %{
               action: :create,
               outcome: :error,
               error: "invalid_redirect_uri",
               reason: :invalid_redirect_uri,
               client_id: nil,
               status: 400
             }

      assert_no_secrets_leaked(meta, ["javascript:alert(1)"])

      # Invalid client metadata (unsupported scope)
      bad_scope_conn =
        post_register(cfg, %{
          "redirect_uris" => [@redirect_uri],
          "token_endpoint_auth_method" => "none",
          "scope" => "read forbidden_scope"
        })

      assert bad_scope_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :registration, :stop])
      assert meta.error == "invalid_client_metadata"
      assert meta.reason == :invalid_scope
      assert_no_secrets_leaked(meta, ["forbidden_scope"])

      # Invalid client metadata (unsupported auth method)
      bad_auth_conn =
        post_register(cfg, %{
          "redirect_uris" => [@redirect_uri],
          "token_endpoint_auth_method" => "client_secret_jwt"
        })

      assert bad_auth_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, meta} = assert_event([:attesto_phoenix, :registration, :stop])
      assert meta.error == "invalid_client_metadata"
      assert meta.reason == :invalid_auth_method

      # Management show success
      show_conn =
        :get
        |> conn("/oauth/register/reg-client-1")
        |> Map.put(:scheme, :https)
        |> put_req_header("authorization", "Bearer " <> reg_token)
        |> put_private(:attesto_phoenix_config, cfg)
        |> RegistrationController.show(%{"client_id" => "reg-client-1"})

      assert show_conn.status == 200
      {_sm, start_meta} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, stop_meta} = assert_event([:attesto_phoenix, :registration, :stop])
      assert start_meta == %{action: :show}

      assert stop_meta == %{
               action: :show,
               outcome: :ok,
               error: nil,
               reason: nil,
               client_id: "reg-client-1",
               status: 200
             }

      assert_no_secrets_leaked(stop_meta, [reg_token])

      # Management update success
      update_body = %{
        "client_id" => "reg-client-1",
        "redirect_uris" => [@redirect_uri],
        "token_endpoint_auth_method" => "none",
        "grant_types" => ["authorization_code"],
        "response_types" => ["code"]
      }

      update_conn =
        :put
        |> conn("/oauth/register/reg-client-1", update_body)
        |> Map.put(:scheme, :https)
        |> put_req_header("content-type", "application/json")
        |> put_req_header("authorization", "Bearer " <> reg_token)
        |> Map.put(:body_params, update_body)
        |> put_private(:attesto_phoenix_config, cfg)
        |> RegistrationController.update(%{"client_id" => "reg-client-1"})

      assert update_conn.status == 200
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, update_meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert update_meta == %{
               action: :update,
               outcome: :ok,
               error: nil,
               reason: nil,
               client_id: "reg-client-1",
               status: 200
             }

      assert_no_secrets_leaked(update_meta, [reg_token])

      # Management delete success
      del_conn =
        :delete
        |> conn("/oauth/register/reg-client-1")
        |> Map.put(:scheme, :https)
        |> put_req_header("authorization", "Bearer " <> reg_token)
        |> put_private(:attesto_phoenix_config, cfg)
        |> RegistrationController.delete(%{"client_id" => "reg-client-1"})

      assert del_conn.status == 204
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, del_meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert del_meta == %{
               action: :delete,
               outcome: :ok,
               error: nil,
               reason: nil,
               client_id: "reg-client-1",
               status: 204
             }

      # Invalid registration token
      bad_token = "wrong_reg_token_secret_777"

      unauth_conn =
        :get
        |> conn("/oauth/register/reg-client-1")
        |> Map.put(:scheme, :https)
        |> put_req_header("authorization", "Bearer " <> bad_token)
        |> put_private(:attesto_phoenix_config, cfg)
        |> RegistrationController.show(%{"client_id" => "reg-client-1"})

      assert unauth_conn.status == 401
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, unauth_meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert unauth_meta == %{
               action: :show,
               outcome: :error,
               error: "invalid_token",
               reason: :invalid_registration_token,
               client_id: "reg-client-1",
               status: 401
             }

      assert_no_secrets_leaked(unauth_meta, [bad_token, reg_token])

      # HTTP 405 when update callback is absent
      no_update_cfg =
        registration_config(
          load_client: fn
            "reg-client-1" -> {:ok, stored_client}
            _ -> {:error, :not_found}
          end,
          client_registration_access_token_hash: fn client -> client.registration_access_token_hash end,
          client_registration_metadata: fn client -> client end,
          update_client: nil
        )

      mna_conn =
        :put
        |> conn("/oauth/register/reg-client-1", %{})
        |> Map.put(:scheme, :https)
        |> put_req_header("content-type", "application/json")
        |> put_req_header("authorization", "Bearer " <> reg_token)
        |> put_private(:attesto_phoenix_config, no_update_cfg)
        |> RegistrationController.update(%{"client_id" => "reg-client-1"})

      assert mna_conn.status == 405
      {_sm, _} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, mna_meta} = assert_event([:attesto_phoenix, :registration, :stop])

      assert mna_meta == %{
               action: :update,
               outcome: :error,
               error: nil,
               reason: :method_not_allowed,
               client_id: "reg-client-1",
               status: 405
             }
    end

    test "emits privacy-safe exception telemetry when :register_client raises" do
      secret_msg = "registration db secret_client_payload_abc"

      cfg =
        registration_config(
          register_client: fn _attrs ->
            raise RuntimeError, secret_msg
          end
        )

      assert_raise RuntimeError, secret_msg, fn ->
        post_register(cfg, %{
          "redirect_uris" => [@redirect_uri],
          "token_endpoint_auth_method" => "none"
        })
      end

      {_sm, start_meta} = assert_event([:attesto_phoenix, :registration, :start])
      {_meas, exc_meta} = assert_event([:attesto_phoenix, :registration, :exception])
      refute_received {:telemetry_event, [:attesto_phoenix, :registration, :stop], _, _}

      assert start_meta == %{action: :create}

      assert exc_meta == %{
               action: :create,
               outcome: :exception,
               kind: :error,
               error: "server_error",
               reason: :runtime_error,
               client_id: nil,
               status: 500
             }

      assert_no_secrets_leaked(exc_meta, [secret_msg, "secret_client_payload_abc", "telemetry_test.exs"])
    end
  end

  describe "authorization endpoint telemetry" do
    test "emits start and stop for success, interaction handoff, direct errors, and redirect errors without leaking codes or state" do
      # 1. Success redirect
      cfg = authorize_config()

      params = %{
        "response_type" => "code",
        "client_id" => "auth-client",
        "redirect_uri" => @redirect_uri,
        "scope" => "read",
        "state" => "secret-state-token-42",
        "code_challenge" => @code_challenge,
        "code_challenge_method" => "S256"
      }

      ok_conn = get_authorize(cfg, params)
      assert ok_conn.status == 302
      [location] = get_resp_header(ok_conn, "location")
      issued_code = URI.decode_query(URI.parse(location).query)["code"]
      assert is_binary(issued_code)

      {_sm, start_meta} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, stop_meta} = assert_event([:attesto_phoenix, :authorization, :stop])
      assert start_meta == %{}

      assert stop_meta == %{
               outcome: :ok,
               disposition: :redirect,
               error: nil,
               reason: nil,
               client_id: "auth-client",
               status: 302
             }

      assert_no_secrets_leaked(stop_meta, [issued_code, "secret-state-token-42", @code_challenge, @redirect_uri])

      # 2. Authentication interaction handoff
      login_cfg =
        authorize_config(
          authenticate_resource_owner: fn conn, _req, _opts ->
            {:halt, conn |> put_resp_header("location", "/login") |> send_resp(302, "")}
          end
        )

      login_conn = get_authorize(login_cfg, params)
      assert login_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, login_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert login_meta == %{
               outcome: :interaction,
               disposition: :interaction,
               error: nil,
               reason: :authentication_interaction,
               client_id: "auth-client",
               status: 302
             }

      # 2b. Consent interaction handoff
      consent_ui_cfg =
        authorize_config(
          consent: fn conn, _req, _subject ->
            {:halt, conn |> put_resp_header("location", "/consent") |> send_resp(302, "")}
          end
        )

      consent_ui_conn = get_authorize(consent_ui_cfg, params)
      assert consent_ui_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, consent_ui_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert consent_ui_meta == %{
               outcome: :interaction,
               disposition: :interaction,
               error: nil,
               reason: :consent_interaction,
               client_id: "auth-client",
               status: 302
             }

      # 3. Direct error: unknown client
      unknown_conn = get_authorize(cfg, Map.put(params, "client_id", "unknown-auth-client"))
      assert unknown_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, unknown_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert unknown_meta == %{
               outcome: :error,
               disposition: :direct,
               error: "invalid_request",
               reason: :client_unknown,
               client_id: "unknown-auth-client",
               status: 400
             }

      # 4. Direct error: unregistered redirect_uri
      bad_redirect_conn = get_authorize(cfg, Map.put(params, "redirect_uri", "https://evil.example/cb"))
      assert bad_redirect_conn.status == 400
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, bad_redirect_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert bad_redirect_meta == %{
               outcome: :error,
               disposition: :direct,
               error: "invalid_request",
               reason: :redirect_uri_not_registered,
               client_id: "auth-client",
               status: 400
             }

      assert_no_secrets_leaked(bad_redirect_meta, ["evil.example"])

      # 5. Redirect error: invalid_scope
      bad_scope_cfg = authorize_config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)
      bad_scope_conn = get_authorize(bad_scope_cfg, Map.put(params, "scope", "forbidden"))
      assert bad_scope_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, bad_scope_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert bad_scope_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "invalid_scope",
               reason: :invalid_scope,
               client_id: "auth-client",
               status: 302
             }

      assert_no_secrets_leaked(bad_scope_meta, ["forbidden"])

      # 6. Redirect error: unsupported_response_type
      bad_rt_conn = get_authorize(cfg, Map.put(params, "response_type", "token"))
      assert bad_rt_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, bad_rt_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert bad_rt_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "unsupported_response_type",
               reason: :unsupported_response_type,
               client_id: "auth-client",
               status: 302
             }

      # 6b. Redirect error: login_required and consent_required under prompt=none
      no_session_cfg = authorize_config(authenticate_resource_owner: fn _conn, _req, _opts -> {:none} end)
      login_req_conn = get_authorize(no_session_cfg, Map.put(params, "prompt", "none"))
      assert login_req_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, login_req_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert login_req_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "login_required",
               reason: :login_required,
               client_id: "auth-client",
               status: 302
             }

      no_consent_cfg = authorize_config(consent: fn _conn, _req, _subject -> {:denied, :no_prior_grant} end)
      consent_req_conn = get_authorize(no_consent_cfg, Map.put(params, "prompt", "none"))
      assert consent_req_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, consent_req_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert consent_req_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "consent_required",
               reason: :consent_required,
               client_id: "auth-client",
               status: 302
             }

      # 7. Redirect error: access_denied (consent refused)
      denied_cfg = authorize_config(consent: fn _conn, _req, _subject -> {:denied, :user_denied} end)
      denied_conn = get_authorize(denied_cfg, params)
      assert denied_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, denied_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert denied_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "access_denied",
               reason: :access_denied,
               client_id: "auth-client",
               status: 302
             }

      # 8. Redirect error: invalid_target (resource not allowed)
      res_cfg =
        authorize_config(resource_indicators: [allowed_resources: ["https://api-a.example"]])

      res_conn = get_authorize(res_cfg, Map.put(params, "resource", "https://api-b.example/private"))
      assert res_conn.status == 302
      {_sm, _} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, res_meta} = assert_event([:attesto_phoenix, :authorization, :stop])

      assert res_meta == %{
               outcome: :error,
               disposition: :redirect,
               error: "invalid_target",
               reason: :resource_not_allowed,
               client_id: "auth-client",
               status: 302
             }

      assert_no_secrets_leaked(res_meta, ["api-b.example"])
    end

    test "emits privacy-safe exception telemetry on callback crash and duplicate query parameters" do
      secret_msg = "session lookup failed session_cookie=secret_cookie_xyz"

      crashing_cfg =
        authorize_config(
          authenticate_resource_owner: fn _conn, _req, _opts ->
            raise RuntimeError, secret_msg
          end
        )

      params = %{
        "response_type" => "code",
        "client_id" => "auth-client",
        "redirect_uri" => @redirect_uri,
        "scope" => "read",
        "code_challenge" => @code_challenge,
        "code_challenge_method" => "S256"
      }

      assert_raise RuntimeError, secret_msg, fn ->
        get_authorize(crashing_cfg, params)
      end

      {_sm, start_meta} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, exc_meta} = assert_event([:attesto_phoenix, :authorization, :exception])
      refute_received {:telemetry_event, [:attesto_phoenix, :authorization, :stop], _, _}

      assert start_meta == %{}

      assert exc_meta == %{
               outcome: :exception,
               kind: :error,
               error: "server_error",
               reason: :runtime_error,
               client_id: "auth-client",
               status: 500
             }

      assert_no_secrets_leaked(exc_meta, [secret_msg, "secret_cookie_xyz", "telemetry_test.exs"])

      # Duplicate query parameter refused in AuthorizeController.call/2
      dup_conn =
        :get
        |> conn("/oauth/authorize?client_id=a&client_id=b&response_type=code")
        |> Map.put(:scheme, :https)
        |> put_private(:attesto_phoenix_config, authorize_config())
        |> fetch_query_params()

      wrapper =
        assert_raise WrapperError, fn ->
          AuthorizeController.call(dup_conn, :authorize)
        end

      assert %Plug.BadRequestError{} = wrapper.reason

      {_sm, _start_meta} = assert_event([:attesto_phoenix, :authorization, :start])
      {_meas, dup_meta} = assert_event([:attesto_phoenix, :authorization, :stop])
      refute_received {:telemetry_event, [:attesto_phoenix, :authorization, :exception], _, _}

      assert dup_meta == %{
               outcome: :error,
               disposition: :direct,
               error: "invalid_request",
               reason: :duplicate_parameter,
               client_id: nil,
               status: 400
             }
    end
  end

  # ── Helpers ────────────────────────────────────────────────────────────────

  defp token_config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://resource.example",
          keystore: Keystore,
          repo: __MODULE__.Repo,
          require_https: false,
          code_store: ensure_started(CodeStore.ETS),
          refresh_store: ensure_started(RefreshStore.ETS),
          replay_check: fn _key, _ttl -> :ok end,
          principal_kinds: [
            PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}]),
            PrincipalKind.new("user", "usr_")
          ],
          load_client: fn
            "oc_tel-client" -> {:ok, %{id: "oc_tel-client", secret: @client_secret}}
            "revoked-client" -> {:error, :revoked}
            _ -> {:error, :not_found}
          end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn %{secret: expected}, given -> expected == given end,
          client_auth_method: fn _client -> :client_secret_post end,
          client_grant_types: fn _client -> ["authorization_code", "refresh_token", "client_credentials"] end,
          authorize_scope: fn _client, scopes -> {:ok, scopes} end,
          build_principal: fn
            _client, "usr_" <> _ = subject, scopes ->
              %{kind: "user", sub: subject, scopes: scopes, claims: %{}}

            %{id: client_id}, subject, scopes ->
              %{kind: "client", sub: subject, scopes: scopes, claims: %{"client_id" => client_id}}
          end,
          load_principal: fn sub -> {:ok, %{id: sub}} end
        ],
        overrides
      )
    )
  end

  defp registration_config(overrides) do
    base = %{
      issuer: "https://issuer.example",
      audience: "https://api.example.com",
      keystore: Keystore,
      repo: __MODULE__.Repo,
      load_client: fn _id -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _client, _secret -> false end,
      load_principal: fn _subject -> {:error, :not_found} end,
      register_client: fn attrs -> {:ok, attrs} end,
      registration_enabled: true,
      consent: fn _conn, _request, subject -> {:consented, subject} end,
      openid_provider: false,
      scopes_supported: ["read", "write"]
    }

    overrides = Map.new(overrides)
    cfg = struct(Config, Map.merge(base, overrides))

    if Map.has_key?(overrides, :registration_grant_types),
      do: cfg,
      else: %{cfg | registration_grant_types: Config.grant_types_supported(cfg)}
  end

  defp authorize_config(overrides \\ []) do
    Config.new(
      Keyword.merge(
        [
          issuer: "https://issuer.example",
          audience: "https://resource.example",
          keystore: Keystore,
          repo: __MODULE__.Repo,
          require_https: false,
          code_store: ensure_started(CodeStore.ETS),
          scopes_supported: ["read", "write"],
          load_client: fn
            "auth-client" -> {:ok, %{id: "auth-client", public?: true}}
            _ -> {:error, :not_found}
          end,
          verify_dummy_client_secret: fn _secret -> false end,
          verify_client_secret: fn _, _ -> false end,
          client_public?: fn client -> Map.get(client, :public?, false) end,
          client_redirect_uris: fn _client -> [@redirect_uri] end,
          authorize_scope: fn _client, scopes -> {:ok, scopes} end,
          authenticate_resource_owner: fn _conn, _req, _opts -> {:authenticated, %{subject: "usr_tel_1"}} end,
          consent: fn _conn, _req, subject -> {:consented, subject} end,
          load_principal: fn sub -> {:ok, %{id: sub}} end
        ],
        overrides
      )
    )
  end

  defp issue_authorization_code(client_id, subject, scope) do
    store = ensure_started(CodeStore.ETS)

    {:ok, code} =
      AuthorizationCode.issue(store, %{
        client_id: client_id,
        redirect_uri: @redirect_uri,
        subject: subject,
        scope: scope,
        code_challenge: @code_challenge,
        code_challenge_method: "S256"
      })

    code
  end

  defp post_token(host, params, extra_headers \\ []) do
    body = URI.encode_query(params)

    conn =
      :post
      |> conn("/oauth/token", body)
      |> put_private(:attesto_phoenix_config, host)
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> Map.put(:params, params)
      |> Map.put(:body_params, params)

    conn =
      Enum.reduce(extra_headers, conn, fn {name, value}, acc ->
        put_req_header(acc, name, value)
      end)

    TokenController.create(conn, params)
  end

  defp post_register(cfg, metadata) do
    :post
    |> conn("/oauth/register", metadata)
    |> Map.put(:scheme, :https)
    |> put_req_header("content-type", "application/json")
    |> Map.put(:body_params, metadata)
    |> put_private(:attesto_phoenix_config, cfg)
    |> RegistrationController.create(%{})
  end

  defp get_authorize(cfg, params) do
    query = URI.encode_query(params)

    :get
    |> conn("/oauth/authorize?" <> query)
    |> Map.put(:scheme, :https)
    |> put_private(:attesto_phoenix_config, cfg)
    |> fetch_query_params()
    |> AuthorizeController.authorize(params)
  end

  defp ensure_started(store) do
    case store.start_link([]) do
      {:ok, _pid} -> store
      {:error, {:already_started, _pid}} -> store
    end
  end

  defp assert_event(expected_event) do
    assert_received {:telemetry_event, ^expected_event, measurements, metadata}
    {measurements, metadata}
  end

  defp drain_events do
    receive do
      {:telemetry_event, _, _, _} -> drain_events()
    after
      0 -> :ok
    end
  end

  defp assert_no_secrets_leaked(metadata, forbidden_substrings) do
    serialized = inspect(metadata, limit: :infinity, printable_limit: :infinity)

    for forbidden <- forbidden_substrings, is_binary(forbidden) and forbidden != "" do
      refute String.contains?(serialized, forbidden),
             "expected telemetry metadata not to contain #{inspect(forbidden)}, got: #{serialized}"
    end
  end
end
