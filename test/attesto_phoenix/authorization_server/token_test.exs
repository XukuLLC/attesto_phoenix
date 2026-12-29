defmodule AttestoPhoenix.AuthorizationServer.TokenTest do
  @moduledoc """
  Direct, data-level unit tests for the conn-free token core
  (RFC 6749 §3.2 / §4).

  These exercise `AttestoPhoenix.AuthorizationServer.Token.issue/2` against a
  `%Request{}` of plain data - no `Plug.Conn`, no controller. The focus is the
  contract the controller depends on: the function returns the RFC 6749 §5.1
  response body (or an `OAuthError`) together with the audit events it produced
  *as data* (the core emits nothing itself), and it never touches a conn.
  """
  use ExUnit.Case, async: false

  alias Attesto.CodeStore.ETS
  alias AttestoPhoenix.AuthorizationServer.SubjectIdentifier
  alias AttestoPhoenix.AuthorizationServer.Token
  alias AttestoPhoenix.AuthorizationServer.Token.Request
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient
  alias AttestoPhoenix.{Config, Event, OAuthError}

  # A throwaway RSA keypair for the minting paths.
  @signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)
  @code_verifier "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
  @code_challenge "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
  @redirect_uri "https://client.example/cb"
  @issuer "https://issuer.example"
  @other_issuer "https://other-issuer.example"
  @refresh_issuer_claim "urn:attesto:refresh-token:issuer"
  @grant_token_exchange "urn:ietf:params:oauth:grant-type:token-exchange"
  @grant_pre_authorized_code "urn:ietf:params:oauth:grant-type:pre-authorized_code"
  @subject_token_type_access_token "urn:ietf:params:oauth:token-type:access_token"

  defmodule Keystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem do
      :attesto_phoenix
      |> Application.fetch_env!(__MODULE__)
      |> Keyword.fetch!(:signing_pem)
    end

    @impl true
    def verification_pems, do: [signing_pem()]
  end

  defmodule StubRepo do
    @moduledoc false
  end

  defmodule OneShotLookupFailureCodeStore do
    @moduledoc false
    use Attesto.Test.CodeStoreDelegates, to: ETS

    def fail_next_lookup, do: Process.put({__MODULE__, :fail_next_lookup}, true)

    @impl true
    def put(record), do: ETS.put(record)

    @impl true
    def read(code_hash) do
      if Process.delete({__MODULE__, :fail_next_lookup}) do
        {:error, :store_unavailable}
      else
        ETS.read(code_hash)
      end
    end

    @impl true
    def claim(code_hash) do
      send(self(), {__MODULE__, :take_called})
      ETS.claim(code_hash)
    end
  end

  defmodule ChallengeDroppingCodeStore do
    @moduledoc false
    use Attesto.Test.CodeStoreDelegates, to: ETS

    @impl true
    def read(code_hash) do
      case ETS.read(code_hash) do
        {:ok, %{data: data} = record} -> {:ok, %{record | data: Map.put(data, :code_challenge, nil)}}
        other -> other
      end
    end

    @impl true
    def claim(code_hash) do
      send(self(), {__MODULE__, :claim_called})
      ETS.claim(code_hash)
    end
  end

  defmodule OneShotLookupFailureRefreshStore do
    @moduledoc false
    @behaviour Attesto.RefreshStore

    alias Attesto.RefreshStore.ETS

    def fail_next_lookup, do: Process.put({__MODULE__, :fail_next_lookup}, true)

    @impl true
    def insert(record), do: ETS.insert(record)

    @impl true
    def get(token_hash) do
      if Process.delete({__MODULE__, :fail_next_lookup}) do
        {:error, :store_unavailable}
      else
        ETS.get(token_hash)
      end
    end

    @impl true
    def rotate(parent_hash, child, successor, opts), do: ETS.rotate(parent_hash, child, successor, opts)

    @impl true
    def revoke_family(family_id), do: ETS.revoke_family(family_id)
  end

  defmodule RevokedAccessTokenStore do
    @moduledoc false

    use Attesto.Test.CodeStoreDelegates

    @impl true
    def access_token_revoked?(jti), do: jti == Process.get({__MODULE__, :jti})
  end

  # The local Attesto 2.x path reports this operational result when the store
  # can prove its rotation transaction rolled back. The legacy Hex dependency
  # predates that result, so the regression below is guarded by the atomic
  # refresh-store callback's presence.
  defmodule TemporarilyUnavailableRefreshStore do
    @moduledoc false
    @behaviour Attesto.RefreshStore

    @token "refresh-token-for-temporary-failure"
    @issuer "https://issuer.example"
    @refresh_issuer_claim "urn:attesto:refresh-token:issuer"

    def token, do: @token

    @impl true
    def insert(_record), do: :ok

    @impl true
    def get(token_hash) do
      if token_hash == Attesto.Secret.hash(@token) do
        {:ok,
         %{
           token_hash: token_hash,
           family_id: "family-temporary-failure",
           generation: 0,
           data: %{
             subject: "oc_user-1",
             scope: ["read"],
             resource: [],
             client_id: "client-1",
             dpop_jkt: nil,
             acr: nil,
             auth_time: nil,
             claims: %{@refresh_issuer_claim => @issuer}
           },
           expires_at: System.system_time(:second) + 600,
           consumed: false,
           consumed_at: nil,
           successor: nil
         }}
      else
        :error
      end
    end

    def consume(_token_hash, _opts), do: :error

    def remember_successor(_token_hash, _successor, _opts), do: :error

    @impl true
    def revoke_family(_family_id), do: :ok

    # Attesto 2.x's atomic rotation callback deliberately returns this only
    # after rolling back the proposed parent/child transition.
    @impl true
    def rotate(_parent_hash, _child, _successor, _opts), do: {:error, :invalid_rotation}
  end

  # One principal kind so `Attesto.Token.mint/3` has a kind to issue under.
  @client_kind Attesto.PrincipalKind.new("client", "oc_", required_claims: [{"client_id", :non_empty_string}])

  @client %{id: "client-1", public?: false}

  setup do
    Application.put_env(:attesto_phoenix, __MODULE__.Keystore, signing_pem: @signing_pem)
    on_exit(fn -> Application.delete_env(:attesto_phoenix, __MODULE__.Keystore) end)
    :ok
  end

  # The grants this host registers its clients for (`:client_grant_types`).
  @registered_grants [
    "authorization_code",
    "refresh_token",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:device_code",
    "urn:ietf:params:oauth:grant-type:pre-authorized_code",
    "urn:openid:params:grant-type:ciba"
  ]

  defp config(overrides \\ []) do
    [
      issuer: @issuer,
      audience: "https://issuer.example",
      keystore: __MODULE__.Keystore,
      repo: StubRepo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _client, _given -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_public?: fn client -> Map.get(client, :public?, false) end,
      client_id: fn client -> Map.get(client, :id) end,
      client_grant_types: fn _client -> @registered_grants end,
      authorize_scope: fn _client, requested -> {:ok, requested} end,
      principal_kinds: [@client_kind],
      build_principal: fn client, subject, scope ->
        %{
          kind: "client",
          sub: ensure_sub(subject),
          scopes: scope,
          claims: %{"client_id" => Map.get(client, :id, "unknown")}
        }
      end
    ]
    |> Keyword.merge(overrides)
    |> Config.new()
  end

  defp ensure_sub("oc_" <> _ = sub), do: sub
  defp ensure_sub(sub), do: "oc_" <> to_string(sub)

  # Decode the unverified JWT payload's `aud` claim (string or array).
  defp aud!(jwt) when is_binary(jwt) do
    [_header, payload | _] = String.split(jwt, ".")
    {:ok, json} = Base.url_decode64(payload, padding: false)
    JSON.decode!(json)["aud"]
  end

  defp claim!(jwt, key) when is_binary(jwt) do
    [_header, payload | _] = String.split(jwt, ".")
    {:ok, json} = Base.url_decode64(payload, padding: false)
    JSON.decode!(json)[key]
  end

  defp start_code_store(subject, scope) do
    case start_supervised(ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    ETS.reset()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ETS, %{
        client_id: "client-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256"
      })

    Process.put(:auth_code, code)
    ETS
  end

  # A code carrying an explicit `family_id`. `Attesto.AuthorizationCode.issue/2`
  # never generates one, so `start_code_store/2` above yields `family_id: nil`;
  # this variant is how a test opts into a real authorization-code family.
  defp start_code_store_with_family(subject, scope, family_id) do
    case start_supervised(ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    ETS.reset()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ETS, %{
        client_id: "client-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        family_id: family_id
      })

    Process.put(:auth_code, code)
    ETS
  end

  defp grant_id_code_request(config) do
    request(config,
      request_client_id: "client-1",
      grant_type: "authorization_code",
      params: %{
        "code" => Process.get(:auth_code),
        "code_verifier" => @code_verifier,
        "redirect_uri" => @redirect_uri
      }
    )
  end

  defp grant_id_refresh_request(config, refresh_token) do
    request(config,
      request_client_id: "client-1",
      grant_type: "refresh_token",
      params: %{"refresh_token" => refresh_token}
    )
  end

  defp grant_id_exchange_request(config, subject_token) do
    request(config,
      grant_type: @grant_token_exchange,
      params: %{
        "subject_token" => subject_token,
        "subject_token_type" => @subject_token_type_access_token
      }
    )
  end

  # A code carrying the RFC 9470 authentication context the authorize controller
  # would have recorded (acr/auth_time in the code's claims).
  defp start_code_store_with_auth_context(subject, scope, acr, auth_time) do
    case start_supervised(ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    ETS.reset()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ETS, %{
        client_id: "client-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        claims: %{"acr" => acr, "auth_time" => auth_time}
      })

    Process.put(:auth_code, code)
    ETS
  end

  defp start_code_store_with_claims(subject, scope, claims, resource) do
    case start_supervised(ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    ETS.reset()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ETS, %{
        client_id: "client-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        resource: resource,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        claims: claims
      })

    Process.put(:auth_code, code)
    ETS
  end

  # A code carrying the OID4VCI `credential_configuration_ids` claim the
  # authorize controller would have recorded onto the code after validating
  # the request's `openid_credential` `authorization_details` (see
  # `AttestoPhoenix.Controller.AuthorizeController.code_claims/3`).
  defp start_code_store_with_credential_configuration_ids(subject, scope, credential_configuration_ids) do
    case start_supervised(ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    ETS.reset()

    {:ok, code} =
      Attesto.AuthorizationCode.issue(ETS, %{
        client_id: "client-1",
        redirect_uri: @redirect_uri,
        scope: scope,
        subject: subject,
        code_challenge: @code_challenge,
        code_challenge_method: "S256",
        claims: %{"credential_configuration_ids" => credential_configuration_ids}
      })

    Process.put(:auth_code, code)
    ETS
  end

  defp start_refresh_store do
    case start_supervised(Attesto.RefreshStore.ETS) do
      {:ok, _pid} -> :ok
      {:error, {:already_started, _pid}} -> :ok
    end

    Attesto.RefreshStore.ETS.reset()
    Attesto.RefreshStore.ETS
  end

  # An authorization-code config whose code redeems into a refresh family
  # (`offline_access`) under the given refresh-token lifetime.
  defp refresh_ttl_config(ttl) do
    config(
      code_store: start_code_store("oc_user-1", ["read", "offline_access"]),
      refresh_store: start_refresh_store(),
      refresh_token_ttl: ttl
    )
  end

  defp refresh_record!(token) do
    {:ok, record} = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(token))
    record
  end

  defp dpop_proof_and_jkt do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_, public_map} = JOSE.JWK.to_public_map(jwk)

    payload = %{
      "htm" => "POST",
      "htu" => "https://issuer.example/oauth/token",
      "iat" => System.system_time(:second),
      "jti" => 16 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)
    }

    header = %{"alg" => "ES256", "typ" => "dpop+jwt", "jwk" => public_map}
    {_, compact} = jwk |> JOSE.JWT.sign(header, payload) |> JOSE.JWS.compact()
    {compact, Attesto.DPoP.compute_jkt(public_map)}
  end

  defp self_signed_cert_der do
    %{cert: der} = :public_key.pkix_test_root_cert(~c"CN=attesto-test", [])
    der
  end

  defp request(config, overrides) do
    fields =
      [
        config: config,
        client: @client,
        # Confidential by default; client_credentials/token-exchange require it.
        # Tests of the public-client gate override this with :none.
        client_auth_method: :client_secret_basic,
        grant_type: "client_credentials",
        params: %{},
        sender_constraint_input: %{
          dpop_proof: nil,
          mtls_cert_der: nil,
          http_uri: "https://issuer.example/oauth/token",
          http_method: "POST"
        },
        client_ip: "203.0.113.7",
        request_client_id: nil
      ]
      |> Keyword.merge(overrides)

    struct!(Request, fields)
  end

  describe "client_credentials grant (RFC 6749 §4.4)" do
    test "a self-asserted CIMD key never unlocks confidential-only grants" do
      client = %CIMDClient{
        metadata: %{
          "client_id" => "https://attacker.example/client.json",
          "grant_types" => ["client_credentials"],
          "token_endpoint_auth_method" => "private_key_jwt"
        }
      }

      config = config()

      request =
        request(config,
          client: client,
          client_auth_method: :private_key_jwt,
          request_client_id: client.metadata["client_id"],
          params: %{"scope" => "read"}
        )

      assert {:error, %OAuthError{error: :invalid_client}, _events} = Token.issue(config, request)
    end

    test "scope policy cannot add scopes omitted from an explicit request" do
      config = config(authorize_scope: fn _client, _requested -> {:ok, ["read", "admin"]} end)
      request = request(config, params: %{"scope" => "read"})

      assert {:error, %OAuthError{error: :invalid_scope}, _events} = Token.issue(config, request)
    end

    test "direct attested requests require the verified Client Instance Key" do
      config = config()

      for invalid <- [nil, "", "not-a-thumbprint"] do
        unverified = request(config, client_auth_method: :attest_jwt_client_auth, attestation_jkt: invalid)
        assert {:error, %OAuthError{error: :invalid_client}, _events} = Token.issue(config, unverified)
      end

      instance_jkt = JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.thumbprint()
      verified = request(config, client_auth_method: :attest_jwt_client_auth, attestation_jkt: instance_jkt)
      assert {:ok, response, _events} = Token.issue(config, verified)
      assert is_binary(response.access_token)
    end

    test "returns the RFC 6749 §5.1 body and a :token_issued event as data" do
      config = config()
      request = request(config, params: %{"scope" => "read write"})

      assert {:ok, response, events} = Token.issue(config, request)

      assert is_binary(response.access_token)
      assert response.token_type == "Bearer"
      assert is_integer(response.expires_in)
      assert response.scope == "read write"
      assert claim!(response.access_token, "client_id") == "client-1"
      # RFC 6749 §4.4.3: no refresh token for client_credentials.
      refute Map.has_key?(response, :refresh_token)

      assert [%Event{} = event] = events

      assert %Event{
               name: :token_issued,
               client_id: "client-1",
               grant_type: "client_credentials",
               scope: "read write",
               # No resource owner on client_credentials.
               subject: nil
             } = event

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "Bearer",
               sender_constraint: :none,
               cnf: nil
             }
    end

    test "RFC 8707: an allow-listed resource sets the access token aud to that resource" do
      resource = "https://api.example/mcp"
      config = config(resource_indicators: [allowed_resources: [resource]])
      request = request(config, params: %{"scope" => "read", "resource" => resource})

      assert {:ok, response, _} = Token.issue(config, request)
      assert aud!(response.access_token) == resource
    end

    test "RFC 8707: multiple allow-listed resources mint an aud array" do
      a = "https://a.example/api"
      b = "https://b.example/api"
      config = config(resource_indicators: [allowed_resources: [a, b]])
      request = request(config, params: %{"scope" => "read", "resource" => [a, b]})

      assert {:ok, response, _} = Token.issue(config, request)
      assert aud!(response.access_token) == [a, b]
    end

    test "RFC 8707: a resource the server does not serve is invalid_target" do
      config = config()
      request = request(config, params: %{"scope" => "read", "resource" => "https://evil.example/api"})

      assert {:error, %OAuthError{error: :invalid_target}, _} = Token.issue(config, request)
    end

    test "RFC 8707: without a resource the aud falls back to config.audience" do
      config = config()
      request = request(config, params: %{"scope" => "read"})

      assert {:ok, response, _} = Token.issue(config, request)
      assert aud!(response.access_token) == "https://issuer.example"
    end

    test "a DPoP-bound token_issued event carries the token type and jkt" do
      {proof, jkt} = dpop_proof_and_jkt()

      config =
        config(
          dpop_enabled: true,
          replay_check: fn _key, _ttl -> :ok end
        )

      request =
        request(config,
          params: %{"scope" => "read"},
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert {:ok, response, [%Event{name: :token_issued} = event]} = Token.issue(config, request)
      assert response.token_type == "DPoP"

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "DPoP",
               sender_constraint: :dpop,
               cnf: %{"jkt" => jkt}
             }
    end

    test "an mTLS-bound token_issued event carries the bearer type and certificate thumbprint" do
      der = self_signed_cert_der()
      {:ok, thumbprint} = Attesto.MTLS.compute_thumbprint(der)
      config = config(mtls_enabled: true, cert_der: fn _conn -> der end)

      request =
        request(config,
          params: %{"scope" => "read"},
          sender_constraint_input: %{
            dpop_proof: nil,
            mtls_cert_der: der,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert {:ok, response, [%Event{name: :token_issued} = event]} = Token.issue(config, request)
      assert response.token_type == "Bearer"

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "Bearer",
               sender_constraint: :mtls,
               cnf: %{"x5t#S256" => thumbprint}
             }
    end

    test "the core emits nothing itself: a configured :on_event is not invoked" do
      test_pid = self()
      config = config(on_event: fn event -> send(test_pid, {:event, event}) end)
      request = request(config, params: %{"scope" => "read"})

      assert {:ok, _response, [_event]} = Token.issue(config, request)
      refute_received {:event, _}
    end
  end

  if Code.ensure_loaded?(Attesto.RefreshStore.ETS) and function_exported?(Attesto.RefreshStore.ETS, :rotate, 4) do
    describe "temporarily unavailable refresh rotation" do
      test "returns HTTP-neutral OAuth 503 data and the matching denial event" do
        config = config(refresh_store: TemporarilyUnavailableRefreshStore)

        request =
          request(config,
            grant_type: "refresh_token",
            params: %{"refresh_token" => TemporarilyUnavailableRefreshStore.token()}
          )

        assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}, [event]} =
                 Token.issue(config, request)

        assert %Event{
                 name: :token_denied,
                 result: "temporarily_unavailable",
                 metadata: %{error: "temporarily_unavailable", http_status: 503}
               } = event

        assert {:ok, %{consumed: false}} =
                 TemporarilyUnavailableRefreshStore.get(Attesto.Secret.hash(TemporarilyUnavailableRefreshStore.token()))
      end

      test "logs only the fixed operational diagnostic" do
        config = config(refresh_store: TemporarilyUnavailableRefreshStore)

        request =
          request(config,
            grant_type: "refresh_token",
            params: %{"refresh_token" => TemporarilyUnavailableRefreshStore.token()}
          )

        log =
          ExUnit.CaptureLog.capture_log(fn ->
            assert {:error, %OAuthError{error: :temporarily_unavailable, status: 503}, _events} =
                     Token.issue(config, request)
          end)

        assert log =~ "refresh token rotation temporarily unavailable; retry the request"
        refute log =~ "invalid_rotation"
        refute log =~ TemporarilyUnavailableRefreshStore.token()
      end
    end
  end

  describe "authorization_code grant (RFC 6749 §4.1)" do
    test "scope policy cannot exceed the authorization code's stored grant" do
      code_store = start_code_store("oc_user-1", ["read"])

      config =
        config(
          code_store: code_store,
          authorize_scope: fn _client, _requested -> {:ok, ["read", "admin"]} end
        )

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, grant_id_code_request(config))
    end

    test "a deferred DPoP lookup fault cannot bypass replay claiming and consume a code" do
      start_code_store("oc_user-1", ["read"])
      OneShotLookupFailureCodeStore.fail_next_lookup()
      test_pid = self()

      config =
        config(
          code_store: OneShotLookupFailureCodeStore,
          dpop_enabled: true,
          replay_check: fn _key, _ttl ->
            send(test_pid, :dpop_replay_claimed)
            :ok
          end
        )

      {proof, _jkt} = dpop_proof_and_jkt()
      public_client = Map.put(@client, :public?, true)

      request =
        request(config,
          client: public_client,
          client_auth_method: :none,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          },
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert_raise RuntimeError, ~r/read\/1 violated its grant-store return contract/, fn ->
        Token.issue(config, request)
      end

      refute_received {OneShotLookupFailureCodeStore, :take_called}
      refute_received :dpop_replay_claimed

      assert {:ok, _entry} =
               ETS.read(Attesto.Secret.hash(Process.get(:auth_code)))
    end

    test "refuses redemption with invalid_grant when policy requires PKCE and the store returns code_challenge: nil" do
      start_code_store("oc_user-1", ["read"])
      test_pid = self()

      # Default require_pkce: true for a confidential client.
      confidential_config =
        config(
          code_store: ChallengeDroppingCodeStore,
          build_principal: fn client, subject, scope ->
            send(test_pid, :mint_called)
            %{kind: "client", sub: ensure_sub(subject), scopes: scope, claims: %{"client_id" => client.id}}
          end
        )

      req =
        request(confidential_config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:error, %OAuthError{error: :invalid_grant, status: 400}, _events} =
               Token.issue(confidential_config, req)

      refute_received {ChallengeDroppingCodeStore, :claim_called}
      refute_received :mint_called

      # Public client still requires PKCE even when require_pkce: false.
      public_config =
        config(
          code_store: ChallengeDroppingCodeStore,
          require_pkce: false,
          client_public?: fn c -> Map.get(c, :public?, false) end,
          build_principal: fn client, subject, scope ->
            send(test_pid, :mint_called)
            %{kind: "client", sub: ensure_sub(subject), scopes: scope, claims: %{"client_id" => client.id}}
          end
        )

      public_req =
        request(public_config,
          client: Map.put(@client, :public?, true),
          client_auth_method: :none,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:error, %OAuthError{error: :invalid_grant, status: 400}, _events} =
               Token.issue(public_config, public_req)

      refute_received {ChallengeDroppingCodeStore, :claim_called}
      refute_received :mint_called
    end

    test "refuses code_verifier (including empty string) when a code was issued without a challenge (RFC 9700 §4.8.2)" do
      start_supervised!(ETS)
      ETS.reset()

      {:ok, code} =
        Attesto.AuthorizationCode.issue(ETS, %{
          client_id: "client-1",
          subject: "oc_user-1",
          scope: ["read"],
          redirect_uri: @redirect_uri,
          code_challenge: nil,
          code_challenge_method: nil,
          family_id: "no-pkce-family"
        })

      config = config(code_store: ETS, require_pkce: false)

      for bad_verifier <- [@code_verifier, ""] do
        req =
          request(config,
            grant_type: "authorization_code",
            params: %{
              "code" => code,
              "redirect_uri" => @redirect_uri,
              "code_verifier" => bad_verifier
            }
          )

        assert {:error, %OAuthError{error: :invalid_grant, status: 400}, _events} = Token.issue(config, req)
      end

      # Without code_verifier, the relaxed confidential code still redeems.
      ok_req =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => code,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, ok_req)
      assert is_binary(response.access_token)
    end

    test "a pairwise client's ID Token and access token carry the derived sub; each token seals the host subject separately" do
      salt = String.duplicate("k", 32)
      code_store = start_code_store("oc_user-1", ["openid"])

      config =
        config(
          code_store: code_store,
          client_id: nil,
          client_redirect_uris: fn _client -> [@redirect_uri] end,
          client_grant_types: fn _client -> ["authorization_code"] end,
          client_subject_type: fn _client -> "pairwise" end,
          pairwise_subject_salt: salt
        )

      code_request =
        request(config,
          request_client_id: "client-1",
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, code_request)

      sector = URI.parse(@redirect_uri).host
      pairwise_sub = Attesto.PairwiseSubject.derive(sector, "oc_user-1", salt)

      assert claim!(response.id_token, "sub") == pairwise_sub
      assert claim!(response.access_token, "sub") == pairwise_sub
      assert sealed = claim!(response.access_token, Attesto.PairwiseSubject.sealed_claim())
      assert {:ok, "oc_user-1"} = Attesto.PairwiseSubject.unseal_subject(sealed, pairwise_sub, salt)
      refute sealed =~ "oc_user-1"

      # Second issuance produces a distinct nonce/ciphertext.
      code_store2 = start_code_store("oc_user-1", ["openid"])
      config2 = %{config | code_store: code_store2}

      assert {:ok, response2, _events} =
               Token.issue(
                 config2,
                 request(config2,
                   request_client_id: "client-1",
                   grant_type: "authorization_code",
                   params: %{
                     "code" => Process.get(:auth_code),
                     "code_verifier" => @code_verifier,
                     "redirect_uri" => @redirect_uri
                   }
                 )
               )

      refute claim!(response2.access_token, Attesto.PairwiseSubject.sealed_claim()) == sealed

      # Same-deployment resource verification recovers the host subject; corrupted ciphertext fails closed.
      assert {:ok, verified} =
               Attesto.Token.verify(
                 Config.to_attesto_config(config),
                 response.access_token,
                 SubjectIdentifier.verify_opts(config)
               )

      assert verified["sub"] == "oc_user-1"
      assert {:error, :invalid_claims} = Attesto.Token.verify(Config.to_attesto_config(config), response.access_token)
    end

    test "a pairwise client with no sector identifier is issued no tokens" do
      code_store = start_code_store("oc_user-1", ["openid"])

      config =
        config(
          code_store: code_store,
          client_id: nil,
          client_redirect_uris: fn _client -> [@redirect_uri, "https://elsewhere.example/cb"] end,
          client_subject_type: fn _client -> "pairwise" end,
          pairwise_subject_salt: String.duplicate("k", 32)
        )

      code_request =
        request(config,
          request_client_id: "client-1",
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:error, %OAuthError{}, _events} = Token.issue(config, code_request)
    end

    test "one authenticated client_id snapshot binds code, ID Token, refresh family, and rotation" do
      code_store = start_code_store("oc_user-1", ["openid", "offline_access"])
      refresh_store = start_refresh_store()

      config =
        config(
          code_store: code_store,
          refresh_store: refresh_store,
          client_id: nil
        )

      code_request =
        request(config,
          request_client_id: "client-1",
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, code_request)
      assert claim!(response.access_token, "client_id") == "client-1"
      assert claim!(response.id_token, "aud") == "client-1"
      assert is_binary(response.refresh_token)

      refresh_request =
        request(config,
          request_client_id: "client-1",
          grant_type: "refresh_token",
          params: %{"refresh_token" => response.refresh_token}
        )

      assert {:ok, refreshed, [%Event{name: :refresh_rotated, client_id: "client-1", subject: "oc_user-1"}]} =
               Token.issue(config, refresh_request)

      assert claim!(refreshed.access_token, "client_id") == "client-1"
    end

    test "a token_issued event carries bearer sender metadata" do
      code_store = start_code_store("oc_user-1", ["openid"])
      config = config(code_store: code_store)

      request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, [%Event{name: :token_issued} = event]} = Token.issue(config, request)
      assert response.token_type == "Bearer"

      assert event.grant_type == "authorization_code"

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "Bearer",
               sender_constraint: :none,
               cnf: nil
             }
    end

    test "a refresh_issued event carries bearer sender metadata" do
      code_store = start_code_store("oc_user-1", ["read", "offline_access"])
      refresh_store = start_refresh_store()
      config = config(code_store: code_store, refresh_store: refresh_store)

      request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, events} = Token.issue(config, request)
      assert is_binary(response.refresh_token)

      assert [
               %Event{name: :token_issued},
               %Event{
                 name: :refresh_issued,
                 grant_type: "authorization_code",
                 subject: "oc_user-1"
               } = event
             ] = events

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "Bearer",
               sender_constraint: :none,
               cnf: nil
             }
    end
  end

  # The public grant-ID claim is eligible only when the ORIGINAL code carried a
  # usable family. A code without one still gets a core-generated internal
  # refresh family. Rotation continues normally and reuse detection can still
  # revoke that family; the generated value must never be mistaken for
  # eligibility on the first refresh.
  describe "authorization grant ID claim origin eligibility" do
    test "a code with a nil family_id omits the claim on the initial AND refreshed access tokens" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        config(
          code_store: start_code_store_with_family("oc_user-1", ["openid", "offline_access"], nil),
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end,
          authorization_grant_id_claim: claim
        )

      assert {:ok, initial, _events} = Token.issue(config, grant_id_code_request(config))
      refute claim!(initial.access_token, claim)

      # The refresh token still issues - only the public claim is gated.
      assert is_binary(initial.refresh_token)

      assert {:ok, refreshed, _events} =
               Token.issue(config, grant_id_refresh_request(config, initial.refresh_token))

      refute claim!(refreshed.access_token, claim)
    end

    # `""` cannot reach the token endpoint through `Attesto.AuthorizationCode`:
    # it is rejected at issuance, so `nil` is the only reachable "no family"
    # state for a library-issued code. The empty-string arm of
    # `eligible_grant_family_id?/1` therefore defends the custom-code-store
    # path, where a host's `take/1` can hand back any binary it likes.
    test "an empty family_id is refused at code issuance, so only a custom store can produce one" do
      assert {:error, :invalid_family_id} =
               Attesto.AuthorizationCode.issue(ETS, %{
                 client_id: "client-1",
                 redirect_uri: @redirect_uri,
                 scope: ["openid"],
                 subject: "oc_user-1",
                 code_challenge: @code_challenge,
                 code_challenge_method: "S256",
                 family_id: ""
               })
    end

    test "a code with a family_id carries that same claim on the initial AND refreshed access tokens" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        config(
          code_store: start_code_store_with_family("oc_user-1", ["openid", "offline_access"], "fam-1"),
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end,
          authorization_grant_id_claim: claim
        )

      assert {:ok, initial, _events} = Token.issue(config, grant_id_code_request(config))
      assert claim!(initial.access_token, claim) == "fam-1"

      assert {:ok, refreshed, _events} =
               Token.issue(config, grant_id_refresh_request(config, initial.refresh_token))

      assert claim!(refreshed.access_token, claim) == "fam-1"
    end

    test "an issuer-bound authorization-code marker preserves the legacy family-claim fallback" do
      claim = "https://api.example.com/claims/oauth_grant_id"
      refresh_store = start_refresh_store()
      refresh_token = "legacy-refresh-token"
      now = System.system_time(:second)

      assert :ok =
               Attesto.RefreshStore.ETS.insert(%{
                 token_hash: Attesto.Secret.hash(refresh_token),
                 family_id: "legacy-family",
                 generation: 0,
                 data: %{
                   subject: "oc_user-1",
                   scope: ["read"],
                   resource: [],
                   client_id: "client-1",
                   dpop_jkt: nil,
                   acr: nil,
                   auth_time: nil,
                   claims: %{
                     "attesto_phoenix.authorization_grant_type" => "authorization_code",
                     @refresh_issuer_claim => @issuer
                   }
                 },
                 expires_at: now + 600,
                 consumed: false,
                 consumed_at: nil,
                 successor: nil
               })

      config = config(refresh_store: refresh_store, authorization_grant_id_claim: claim)

      assert {:ok, refreshed, _events} =
               Token.issue(config, grant_id_refresh_request(config, refresh_token))

      assert claim!(refreshed.access_token, claim) == "legacy-family"
    end

    test "a family started while the feature was disabled stays ineligible once it is enabled" do
      claim = "https://api.example.com/claims/oauth_grant_id"
      code_store = start_code_store_with_family("oc_user-1", ["openid", "offline_access"], "fam-1")
      refresh_store = start_refresh_store()

      disabled =
        config(
          code_store: code_store,
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end
        )

      assert {:ok, initial, _events} = Token.issue(disabled, grant_id_code_request(disabled))
      refute claim!(initial.access_token, claim)

      # Enabled only after the family started: the provenance marker was never
      # written, so no rotation in this family may introduce the claim.
      enabled = %{disabled | authorization_grant_id_claim: claim}

      assert {:ok, refreshed, _events} =
               Token.issue(enabled, grant_id_refresh_request(enabled, initial.refresh_token))

      refute claim!(refreshed.access_token, claim)
    end

    test "a token exchanged from an access token carrying the claim keeps it" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        config(
          code_store: start_code_store_with_family("oc_user-1", ["read"], "fam-1"),
          authorization_grant_id_claim: claim
        )

      assert {:ok, initial, _events} = Token.issue(config, grant_id_code_request(config))
      assert claim!(initial.access_token, claim) == "fam-1"

      assert {:ok, exchanged, _events} = Token.issue(config, grant_id_exchange_request(config, initial.access_token))
      assert claim!(exchanged.access_token, claim) == "fam-1"
    end

    test "a token exchanged from an access token without the claim carries none" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        config(
          authorization_grant_id_claim: claim,
          build_principal: fn client, subject, scope ->
            %{
              kind: "client",
              sub: ensure_sub(subject),
              scopes: scope,
              claims: %{"client_id" => client.id, claim => "forged"}
            }
          end
        )

      assert {:ok, subject_response, _events} = Token.issue(config, request(config, params: %{"scope" => "read"}))
      refute claim!(subject_response.access_token, claim)

      assert {:ok, exchanged, _events} =
               Token.issue(config, grant_id_exchange_request(config, subject_response.access_token))

      refute claim!(exchanged.access_token, claim)
    end
  end

  describe "OID4VCI authorization_details on the authorization_code grant" do
    test "a code carrying openid_credential authorization_details mints an access token entitled to them, and the response echoes authorization_details" do
      code_store =
        start_code_store_with_credential_configuration_ids(
          "oc_user-1",
          ["openid", "credential"],
          ["UniversityDegreeCredential"]
        )

      config =
        config(
          code_store: code_store,
          credential_configurations_supported: %{
            "UniversityDegreeCredential" => %{"scope" => "credential"}
          }
        )

      request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, request)

      # The same `credential_configuration_ids` claim the pre-authorized_code
      # grant binds, so `CredentialController.entitled?/2` works unchanged.
      assert claim!(response.access_token, "credential_configuration_ids") == ["UniversityDegreeCredential"]

      # OID4VCI §6.2: the token response echoes what was granted.
      assert response.authorization_details == [
               %{
                 "type" => "openid_credential",
                 "credential_configuration_id" => "UniversityDegreeCredential",
                 "credential_identifiers" => ["UniversityDegreeCredential"]
               }
             ]
    end

    test "token-endpoint scope narrowing drops credential ids whose scope the policy refuses and keeps an explicit id without a scope" do
      supported = %{
        "ScopeDerived" => %{"format" => "dc+sd-jwt", "scope" => "cred", "vct" => "https://issuer.example/vct/scope"},
        "Explicit" => %{"format" => "dc+sd-jwt", "scope" => "cred", "vct" => "https://issuer.example/vct/explicit"},
        "Unscoped" => %{"format" => "dc+sd-jwt", "vct" => "https://issuer.example/vct/unscoped"}
      }

      drop_policy = fn _client, requested -> {:ok, requested -- ["cred"]} end

      # Scope-derived id only: dropping `cred` removes both the token claim and echoed authorization_details.
      code_store =
        start_code_store_with_claims(
          "oc_user-1",
          ["openid", "cred"],
          %{
            "credential_configuration_ids" => ["ScopeDerived"],
            "attesto_phoenix.credential_authorization_details_ids" => []
          },
          []
        )

      config =
        config(
          code_store: code_store,
          authorize_scope: drop_policy,
          credential_configurations_supported: supported
        )

      req =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, req)
      assert response.scope == "openid"
      refute claim!(response.access_token, "credential_configuration_ids")
      refute Map.has_key?(response, :authorization_details)

      # Mixed scope-derived + explicit authorization_details: the client may not have `cred`,
      # so both ids behind that scope go, whichever way they were requested.
      mixed_store =
        start_code_store_with_claims(
          "oc_user-1",
          ["openid", "cred"],
          %{
            "credential_configuration_ids" => ["ScopeDerived", "Explicit", "Unscoped"],
            "attesto_phoenix.credential_authorization_details_ids" => ["Explicit", "Unscoped"]
          },
          []
        )

      mixed_config =
        config(
          code_store: mixed_store,
          authorize_scope: drop_policy,
          credential_configurations_supported: supported
        )

      mixed_req =
        request(mixed_config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, mixed_response, _events} = Token.issue(mixed_config, mixed_req)
      assert mixed_response.scope == "openid"
      assert claim!(mixed_response.access_token, "credential_configuration_ids") == ["Unscoped"]

      assert mixed_response.authorization_details == [
               %{
                 "type" => "openid_credential",
                 "credential_configuration_id" => "Unscoped",
                 "credential_identifiers" => ["Unscoped"]
               }
             ]
    end

    test "an ordinary authorization_code grant with no credential details is completely unchanged" do
      code_store = start_code_store("oc_user-1", ["openid"])
      config = config(code_store: code_store)

      request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _events} = Token.issue(config, request)

      refute claim!(response.access_token, "credential_configuration_ids")
      refute Map.has_key?(response, :authorization_details)
    end

    test "refresh_token authorization_details rejects duplicate JSON object keys" do
      code_store =
        start_code_store_with_credential_configuration_ids(
          "oc_user-1",
          ["openid", "credential", "offline_access"],
          ["UniversityDegreeCredential"]
        )

      refresh_store = start_refresh_store()

      config =
        config(
          code_store: code_store,
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end,
          credential_configurations_supported: %{
            "UniversityDegreeCredential" => %{"scope" => "credential"}
          }
        )

      code_request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, %{refresh_token: refresh_token}, _events} = Token.issue(config, code_request)

      dup_details =
        ~s([{"type":"openid_credential","credential_configuration_id":"UniversityDegreeCredential","credential_configuration_id":"ForbiddenCredential"}])

      refresh_req =
        request(config,
          grant_type: "refresh_token",
          params: %{
            "refresh_token" => refresh_token,
            "authorization_details" => dup_details
          }
        )

      assert {:error, %OAuthError{error: :invalid_authorization_details}, _events} =
               Token.issue(config, refresh_req)
    end
  end

  describe "refresh_token grant (RFC 6749 §6)" do
    test "scope policy cannot exceed the rotated refresh context" do
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          resource: [],
          client_id: "client-1",
          issuer: @issuer
        })

      config =
        config(
          refresh_store: refresh_store,
          authorize_scope: fn _client, _requested -> {:ok, ["read", "admin"]} end
        )

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, grant_id_refresh_request(config, refresh_token))
    end

    test "a refresh preserves the validated OIDC requested-claims selection" do
      requested_claims = %{"userinfo" => %{"email" => nil}}

      start_code_store_with_claims(
        "oc_user-1",
        ["openid", "offline_access"],
        %{"claims" => requested_claims},
        []
      )

      config =
        config(
          code_store: ETS,
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end
        )

      assert {:ok, initial, _events} = Token.issue(config, grant_id_code_request(config))
      assert claim!(initial.access_token, "claims") == requested_claims

      assert {:ok, refreshed, _events} =
               Token.issue(config, grant_id_refresh_request(config, initial.refresh_token))

      assert claim!(refreshed.access_token, "claims") == requested_claims
    end

    test "the refresh principal hook receives persisted session context and builds the minted principal" do
      auth_time = 1_700_000_000
      resource = ["https://tenant-a.example/api"]

      code_store =
        start_code_store_with_claims(
          "oc_user-1",
          ["read", "credential", "offline_access"],
          %{
            "sid" => "session-a",
            "acr" => "phr",
            "auth_time" => auth_time,
            "credential_configuration_ids" => ["UniversityDegreeCredential"]
          },
          resource
        )

      refresh_store = start_refresh_store()
      test_pid = self()

      config =
        config(
          code_store: code_store,
          refresh_store: refresh_store,
          credential_configurations_supported: %{
            "UniversityDegreeCredential" => %{"scope" => "credential"}
          },
          build_refresh_principal: fn client, context ->
            send(test_pid, {:refresh_principal, client, context})

            %{
              kind: "client",
              sub: context.subject,
              scopes: context.scope,
              claims: %{"refresh_policy_checked" => true}
            }
          end
        )

      assert {:ok, %{refresh_token: initial}, _events} =
               Token.issue(config, grant_id_code_request(config))

      family_id = refresh_record!(initial).family_id

      assert {:ok, refreshed, [%Event{name: :refresh_rotated}]} =
               Token.issue(config, grant_id_refresh_request(config, initial))

      assert_received {:refresh_principal, @client, context}

      assert context == %{
               subject: "oc_user-1",
               client_id: "client-1",
               issuer: @issuer,
               scope: ["read", "credential", "offline_access"],
               resource: resource,
               family_id: family_id,
               generation: 1,
               acr: "phr",
               auth_time: auth_time,
               session_id: "session-a"
             }

      assert claim!(refreshed.access_token, "refresh_policy_checked") == true
      assert claim!(refreshed.access_token, "client_id") == "client-1"
    end

    test "a refresh principal denial revokes the family without falling back to build_principal" do
      refresh_store = start_refresh_store()

      {:ok, %{token: initial, family_id: family_id}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          resource: ["https://tenant-a.example/api"],
          client_id: "client-1",
          issuer: @issuer,
          claims: %{"attesto_phoenix.session_id" => "terminated-session"}
        })

      test_pid = self()

      config =
        config(
          refresh_store: refresh_store,
          build_principal: fn _client, _subject, _scope ->
            send(test_pid, :fallback_principal_built)
            %{kind: "client", sub: "oc_user-1", scopes: ["read"], claims: %{}}
          end,
          build_refresh_principal: fn _client, context ->
            send(test_pid, {:refresh_denied, context})
            {:error, :invalid_grant}
          end
        )

      request = grant_id_refresh_request(config, initial)

      assert {:error, %OAuthError{error: :invalid_grant}, [%Event{name: :token_denied, result: "invalid_grant"}]} =
               Token.issue(config, request)

      assert_received {:refresh_denied,
                       %{
                         family_id: ^family_id,
                         generation: 1,
                         session_id: "terminated-session"
                       }}

      refute_received :fallback_principal_built
      assert :error = Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(initial))

      assert {:error, %OAuthError{error: :invalid_grant}, [%Event{name: :token_denied}]} =
               Token.issue(config, request)

      refute_received {:refresh_denied, _context}
      refute_received :fallback_principal_built
    end

    test "shared refresh storage keeps issuers isolated before and after parent consumption" do
      refresh_store = start_refresh_store()

      config_a =
        config(
          issuer: @issuer,
          audience: @issuer,
          refresh_store: refresh_store
        )

      config_b =
        config(
          issuer: @other_issuer,
          audience: @other_issuer,
          refresh_store: refresh_store,
          refresh_token_rotation_grace_seconds: 0
        )

      {:ok, initial} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: config_a.issuer
        })

      request_b = grant_id_refresh_request(config_b, initial.token)

      assert {:error, %OAuthError{error: :invalid_grant}, [%Event{name: :token_denied}]} =
               Token.issue(config_b, request_b)

      assert %{consumed: false} = refresh_record!(initial.token)

      assert {:ok, response_a, [%Event{name: :refresh_rotated}]} =
               Token.issue(config_a, grant_id_refresh_request(config_a, initial.token))

      child = response_a.refresh_token
      assert %{consumed: false} = refresh_record!(child)

      # Config B uses a zero retry window. The issuer check must still happen
      # before consumed-parent reuse classification, or this request would
      # revoke A's entire family.
      assert {:error, %OAuthError{error: :invalid_grant}, [%Event{name: :token_denied}]} =
               Token.issue(config_b, request_b)

      assert %{consumed: false} = refresh_record!(child)

      assert {:ok, _response, [%Event{name: :refresh_rotated}]} =
               Token.issue(config_a, grant_id_refresh_request(config_a, child))
    end

    test "Phoenix rejects a legacy unbound family without consuming it or invoking the hook" do
      refresh_store = start_refresh_store()
      test_pid = self()

      {:ok, legacy} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1"
        })

      config =
        config(
          refresh_store: refresh_store,
          build_refresh_principal: fn _client, _context ->
            send(test_pid, :legacy_hook_invoked)
            %{kind: "client", sub: "oc_user-1", scopes: ["read"], claims: %{}}
          end
        )

      assert {:error, %OAuthError{error: :invalid_grant}, [%Event{name: :token_denied}]} =
               Token.issue(config, grant_id_refresh_request(config, legacy.token))

      assert %{consumed: false} = refresh_record!(legacy.token)
      refute_received :legacy_hook_invoked
    end

    test "a same-issuer lost-response retry reuses the successor and repeats the same hook context" do
      refresh_store = start_refresh_store()
      test_pid = self()

      {:ok, initial} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          resource: ["https://tenant-a.example/api"],
          client_id: "client-1",
          issuer: @issuer,
          claims: %{"attesto_phoenix.session_id" => "session-a"}
        })

      config =
        config(
          refresh_store: refresh_store,
          build_refresh_principal: fn _client, context ->
            send(test_pid, {:retry_hook, context})

            %{
              kind: "client",
              sub: context.subject,
              scopes: context.scope,
              claims: %{"hook_generation" => context.generation}
            }
          end
        )

      request = grant_id_refresh_request(config, initial.token)

      assert {:ok, first, [%Event{name: :refresh_rotated}]} = Token.issue(config, request)
      assert_received {:retry_hook, first_context}

      assert {:ok, retry, [%Event{name: :refresh_rotated}]} = Token.issue(config, request)
      assert_received {:retry_hook, retry_context}

      assert retry.refresh_token == first.refresh_token
      assert retry_context == first_context
      assert first_context.issuer == @issuer
      assert first_context.family_id == initial.family_id
      assert first_context.generation == 1
      assert first_context.session_id == "session-a"
      refute claim!(first.access_token, @refresh_issuer_claim)
      refute claim!(retry.access_token, @refresh_issuer_claim)
    end

    test "callback faults leave the committed successor recoverable by an identical retry" do
      for failure <- [:raise, :invalid_return] do
        refresh_store = start_refresh_store()
        callback_state = {__MODULE__, :refresh_callback_state, failure}
        Process.put(callback_state, :fail_once)
        test_pid = self()

        {:ok, initial} =
          Attesto.RefreshToken.issue(refresh_store, %{
            subject: "oc_user-1",
            scope: ["read"],
            client_id: "client-1",
            issuer: @issuer
          })

        callback = fn _client, context ->
          send(test_pid, {:faulting_hook, failure, context})

          case Process.get(callback_state) do
            :fail_once ->
              Process.put(callback_state, :recover)

              case failure do
                :raise -> raise "refresh callback failed"
                :invalid_return -> {:error, :unexpected_policy_result}
              end

            :recover ->
              %{
                kind: "client",
                sub: context.subject,
                scopes: context.scope,
                claims: %{}
              }
          end
        end

        config = config(refresh_store: refresh_store, build_refresh_principal: callback)
        request = grant_id_refresh_request(config, initial.token)

        case failure do
          :raise ->
            assert_raise RuntimeError, "refresh callback failed", fn -> Token.issue(config, request) end

          :invalid_return ->
            assert_raise RuntimeError,
                         "AttestoPhoenix.Config :build_refresh_principal callback violated its return contract",
                         fn -> Token.issue(config, request) end
        end

        parent = refresh_record!(initial.token)
        assert parent.consumed
        successor = parent.successor.token
        assert %{consumed: false} = refresh_record!(successor)

        assert {:ok, recovered, [%Event{name: :refresh_rotated}]} = Token.issue(config, request)
        assert recovered.refresh_token == successor

        assert_received {:faulting_hook, ^failure, first_context}
        assert_received {:faulting_hook, ^failure, recovered_context}
        assert recovered_context == first_context
        assert recovered_context.issuer == @issuer
        assert recovered_context.family_id == initial.family_id
        assert recovered_context.generation == 1

        Process.delete(callback_state)
      end
    end

    test "a deferred DPoP lookup fault cannot bypass replay claiming and rotate a refresh token" do
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer
        })

      OneShotLookupFailureRefreshStore.fail_next_lookup()
      test_pid = self()

      config =
        config(
          refresh_store: OneShotLookupFailureRefreshStore,
          dpop_enabled: true,
          replay_check: fn _key, _ttl ->
            send(test_pid, :dpop_replay_claimed)
            :ok
          end
        )

      {proof, _jkt} = dpop_proof_and_jkt()
      public_client = Map.put(@client, :public?, true)

      request =
        request(config,
          client: public_client,
          client_auth_method: :none,
          grant_type: "refresh_token",
          params: %{"refresh_token" => refresh_token},
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert_raise RuntimeError, ~r/get\/1 violated its grant-store return contract/, fn ->
        Token.issue(config, request)
      end

      refute_received :dpop_replay_claimed

      assert {:ok, %{consumed: false}} =
               Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
    end

    test "another client presenting a refresh token does not claim its DPoP proof" do
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer
        })

      test_pid = self()

      config =
        config(
          refresh_store: refresh_store,
          dpop_enabled: true,
          replay_check: fn _key, _ttl ->
            send(test_pid, :dpop_replay_claimed)
            :ok
          end
        )

      {proof, _jkt} = dpop_proof_and_jkt()
      other_client = @client |> Map.put(:id, "client-2") |> Map.put(:public?, true)

      request =
        request(config,
          client: other_client,
          client_auth_method: :none,
          grant_type: "refresh_token",
          request_client_id: "client-2",
          params: %{"refresh_token" => refresh_token},
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert {:error, %OAuthError{error: :invalid_grant, error_description: description}, _events} =
               Token.issue(config, request)

      assert description == "the refresh token is invalid or its authorization was revoked"
      refute_received :dpop_replay_claimed

      assert {:ok, %{consumed: false}} =
               Attesto.RefreshStore.ETS.get(Attesto.Secret.hash(refresh_token))
    end

    test "another client cannot tell a real credential refresh token from an unknown one" do
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer,
          claims: %{
            "credential_configuration_ids" => ["PID"],
            "attesto_phoenix.credential_authorization_details_ids" => ["PID"]
          }
        })

      config =
        config(
          refresh_store: refresh_store,
          credential_configurations_supported: %{
            "PID" => %{format: "dc+sd-jwt", vct: "https://issuer.example/credentials/pid", scope: "read"}
          }
        )

      details = ~s([{"type":"openid_credential","credential_configuration_id":"PID"}])

      present = fn token, client_id ->
        request =
          request(config,
            client: Map.put(@client, :id, client_id),
            grant_type: "refresh_token",
            request_client_id: client_id,
            params: %{"refresh_token" => token, "authorization_details" => details}
          )

        case Token.issue(config, request) do
          {:error, error, _events} -> {:error, error}
          {:error, error} -> {:error, error}
          other -> other
        end
      end

      assert present.(refresh_token, "client-2") == present.("not-a-real-refresh-token", "client-2")
      assert {:ok, %{refresh_token: _}, _events} = present.(refresh_token, "client-1")
    end

    test "a DPoP refresh_rotated event carries the token type and jkt" do
      {proof, jkt} = dpop_proof_and_jkt()
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer,
          dpop_jkt: jkt
        })

      config =
        config(
          refresh_store: refresh_store,
          dpop_enabled: true,
          replay_check: fn _key, _ttl -> :ok end
        )

      public_client = Map.put(@client, :public?, true)

      request =
        request(config,
          client: public_client,
          client_auth_method: :none,
          grant_type: "refresh_token",
          params: %{"refresh_token" => refresh_token},
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert {:ok, response, [%Event{name: :refresh_rotated, subject: "oc_user-1"} = event]} =
               Token.issue(config, request)

      assert response.token_type == "DPoP"
      assert is_binary(response.refresh_token)

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "DPoP",
               sender_constraint: :dpop,
               cnf: %{"jkt" => jkt}
             }
    end

    test "an actual refresh-token reuse returns the advertised reuse event before the denial event" do
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer
        })

      config =
        config(
          refresh_store: refresh_store,
          refresh_token_rotation_grace_seconds: 0
        )

      request = request(config, grant_type: "refresh_token", params: %{"refresh_token" => refresh_token})

      assert {:ok, _response, [%Event{name: :refresh_rotated, subject: "oc_user-1"}]} =
               Token.issue(config, request)

      assert {:error, %OAuthError{error: :invalid_grant},
              [
                %Event{
                  name: :refresh_reuse_detected,
                  client_id: "client-1",
                  grant_type: "refresh_token",
                  result: :reuse_detected,
                  metadata: %{client_ip: "203.0.113.7", reason: :reuse_detected}
                },
                %Event{name: :token_denied, result: "invalid_grant"}
              ]} = Token.issue(config, request)
    end

    test "RFC 9470: a refresh preserves the ORIGINAL auth_time (never re-stamped)" do
      original_auth_time = 1_600_000_000
      refresh_store = start_refresh_store()

      {:ok, %{token: refresh_token}} =
        Attesto.RefreshToken.issue(refresh_store, %{
          subject: "oc_user-1",
          scope: ["read"],
          client_id: "client-1",
          issuer: @issuer,
          acr: "phr",
          auth_time: original_auth_time
        })

      config = config(refresh_store: refresh_store)
      request = request(config, grant_type: "refresh_token", params: %{"refresh_token" => refresh_token})

      assert {:ok, response, _} = Token.issue(config, request)
      # The refreshed access token reports the original authentication event,
      # not "now" — a refresh cannot launder a one-time strong auth into
      # perpetual freshness.
      assert claim!(response.access_token, "acr") == "phr"
      assert claim!(response.access_token, "auth_time") == original_auth_time
    end

    # A rotated refresh token carries the host's `:refresh_token_ttl`, exactly
    # like an initial one. `Attesto.RefreshToken.rotate/3` defaults an absent
    # `:ttl` to 14 days, so both sides of that default are covered: above it a
    # successor would expire before its own parent, below it a successor would
    # outlive the configured policy.
    for {side, ttl} <- [{"above", 30 * 86_400}, {"below", 86_400}] do
      test "a rotated refresh token expires after the configured TTL (#{side} the core default)" do
        ttl = unquote(ttl)
        config = refresh_ttl_config(ttl)

        assert {:ok, %{refresh_token: initial}, _events} = Token.issue(config, grant_id_code_request(config))

        earliest = System.system_time(:second)

        assert {:ok, %{refresh_token: rotated}, _events} =
                 Token.issue(config, grant_id_refresh_request(config, initial))

        latest = System.system_time(:second)

        assert %{generation: 1, expires_at: expires_at} = refresh_record!(rotated)
        assert expires_at in (earliest + ttl)..(latest + ttl)
      end
    end

    test "the refresh core refuses a rotated token once the configured TTL has elapsed" do
      ttl = 86_400
      config = refresh_ttl_config(ttl)

      assert {:ok, %{refresh_token: initial}, _events} = Token.issue(config, grant_id_code_request(config))

      assert {:ok, %{refresh_token: rotated}, _events} =
               Token.issue(config, grant_id_refresh_request(config, initial))

      # The token core has no clock override, so present the successor to the
      # refresh core directly at an instant just past the configured lifetime.
      past_configured_ttl = System.system_time(:second) + ttl + 1

      assert {:error, :expired} =
               Attesto.RefreshToken.rotate(config.refresh_store, rotated,
                 client_id: "client-1",
                 issuer: config.issuer,
                 now: past_configured_ttl
               )

      assert %{consumed: false} = refresh_record!(rotated)
    end

    test "an initial family deadline survives configured lifetime increases" do
      config = %{refresh_ttl_config(86_400) | refresh_token_max_lifetime: 120}
      assert {:ok, %{refresh_token: initial}, _} = Token.issue(config, grant_id_code_request(config))
      initial_record = refresh_record!(initial)
      assert initial_record.expires_at == initial_record.data.family_expires_at

      changed_config = %{config | refresh_token_ttl: 30 * 86_400, refresh_token_max_lifetime: 90 * 86_400}

      assert {:ok, %{refresh_token: rotated}, _} =
               Token.issue(changed_config, grant_id_refresh_request(changed_config, initial))

      assert refresh_record!(rotated).expires_at == initial_record.expires_at
      assert refresh_record!(rotated).data.family_expires_at == initial_record.data.family_expires_at
    end

    test "experimental token timeout reports the issued credential's capped remaining lifetime" do
      config = %{refresh_ttl_config(86_400) | refresh_token_max_lifetime: 120, refresh_token_expiration_metadata: true}

      assert {:ok, %{refresh_token: initial, refresh_token_timeout: timeout} = response, _} =
               Token.issue(config, grant_id_code_request(config))

      assert timeout in 119..120
      refute Map.has_key?(response, :authorization_expires_in)

      assert {:ok, %{refresh_token_timeout: rotated_timeout}, _} =
               Token.issue(config, grant_id_refresh_request(config, initial))

      assert rotated_timeout in 119..120
    end

    test "an access token minted at refresh does not outlive the family deadline" do
      config = %{refresh_ttl_config(86_400) | refresh_token_max_lifetime: 120}
      assert {:ok, %{refresh_token: initial}, _} = Token.issue(config, grant_id_code_request(config))
      deadline = refresh_record!(initial).data.family_expires_at

      assert {:ok, %{access_token: access_token, expires_in: expires_in}, _} =
               Token.issue(config, grant_id_refresh_request(config, initial))

      assert config.access_token_ttl > 120
      assert expires_in in 1..120
      assert claim!(access_token, "exp") <= deadline
    end

    test "an access token minted at refresh keeps the configured lifetime without a family deadline" do
      config = refresh_ttl_config(86_400)
      assert {:ok, %{refresh_token: initial}, _} = Token.issue(config, grant_id_code_request(config))

      assert {:ok, %{expires_in: expires_in}, _} = Token.issue(config, grant_id_refresh_request(config, initial))
      assert expires_in == config.access_token_ttl
    end

    # The sweeper deletes each refresh row by its own `expires_at`. While
    # `:refresh_token_ttl` is unchanged, expiry never decreases along a family,
    # so a sweep can only remove a prefix of the lineage, never a generation
    # between two surviving ones.
    test "expiry never decreases along a refresh family under one configured TTL" do
      config = refresh_ttl_config(30 * 86_400)

      assert {:ok, %{refresh_token: generation_0}, _events} = Token.issue(config, grant_id_code_request(config))

      assert {:ok, %{refresh_token: generation_1}, _events} =
               Token.issue(config, grant_id_refresh_request(config, generation_0))

      assert {:ok, %{refresh_token: generation_2}, _events} =
               Token.issue(config, grant_id_refresh_request(config, generation_1))

      records = Enum.map([generation_0, generation_1, generation_2], &refresh_record!/1)

      assert [0, 1, 2] == Enum.map(records, & &1.generation)
      assert [_one_family] = records |> Enum.map(& &1.family_id) |> Enum.uniq()

      expiries = Enum.map(records, & &1.expires_at)
      assert expiries == Enum.sort(expiries)
    end
  end

  describe "RFC 9470 step-up authentication context" do
    test "the authorization_code grant mints acr/auth_time from the code's claims" do
      auth_time = 1_700_000_000
      code_store = start_code_store_with_auth_context("oc_user-1", ["read"], "phr", auth_time)
      config = config(code_store: code_store)

      request =
        request(config,
          grant_type: "authorization_code",
          params: %{
            "code" => Process.get(:auth_code),
            "code_verifier" => @code_verifier,
            "redirect_uri" => @redirect_uri
          }
        )

      assert {:ok, response, _} = Token.issue(config, request)
      assert claim!(response.access_token, "acr") == "phr"
      assert claim!(response.access_token, "auth_time") == auth_time
    end

    test "a machine grant (client_credentials) mints no acr/auth_time" do
      config = config()
      request = request(config, params: %{"scope" => "read"})

      assert {:ok, response, _} = Token.issue(config, request)
      refute claim!(response.access_token, "acr")
      refute claim!(response.access_token, "auth_time")
    end
  end

  describe "device authorization grant (RFC 8628 §3.4 / §3.5)" do
    setup do
      start_supervised!(Attesto.DeviceCodeStore.ETS)
      Attesto.DeviceCodeStore.ETS.reset()
      :ok
    end

    defp device_config(overrides \\ []) do
      config(
        [
          device_code_store: Attesto.DeviceCodeStore.ETS,
          device_authorization: [enabled: true, poll_interval_seconds: 0],
          authorize_scope: fn _client, requested -> {:ok, requested} end
        ] ++ overrides
      )
    end

    defp issue_device_code(scope \\ ["read"]) do
      {:ok, issued} =
        Attesto.DeviceCode.issue(Attesto.DeviceCodeStore.ETS, %{client_id: "client-1", scope: scope})

      issued
    end

    defp device_request(config, device_code) do
      request(config,
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        params: %{"device_code" => device_code}
      )
    end

    test "pending → authorization_pending (NOT invalid_grant)" do
      config = device_config()
      %{device_code: dc} = issue_device_code()

      assert {:error, %OAuthError{error: :authorization_pending}, _} = Token.issue(config, device_request(config, dc))
    end

    test "denied → access_denied" do
      config = device_config()
      %{device_code: dc, user_code: uc} = issue_device_code()
      :ok = Attesto.DeviceCode.deny(Attesto.DeviceCodeStore.ETS, uc)

      assert {:error, %OAuthError{error: :access_denied}, _} = Token.issue(config, device_request(config, dc))
    end

    test "an unknown device_code → invalid_grant" do
      config = device_config()
      assert {:error, %OAuthError{error: :invalid_grant}, _} = Token.issue(config, device_request(config, "nope"))
    end

    test "approved → mints an access token with the granted scope" do
      config = device_config()
      %{device_code: dc, user_code: uc} = issue_device_code(["read"])
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      assert {:ok, response, [%Event{name: :token_issued, grant_type: "device_code", subject: "user-1"}]} =
               Token.issue(config, device_request(config, dc))

      assert is_binary(response.access_token)
      assert response.scope == "read"
      assert claim!(response.access_token, "sub") == "oc_user-1"
    end

    test "scope policy cannot exceed the approved device grant" do
      config =
        device_config(authorize_scope: fn _client, _requested -> {:ok, ["read", "admin"]} end)

      %{device_code: dc, user_code: uc} = issue_device_code(["read"])
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, device_request(config, dc))
    end

    test "initial and refreshed access tokens omit the configured authorization grant ID claim" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        device_config(
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end,
          authorization_grant_id_claim: claim
        )

      %{device_code: dc, user_code: uc} = issue_device_code(["read"])
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      assert {:ok, initial, _events} = Token.issue(config, device_request(config, dc))
      assert is_binary(initial.refresh_token)
      refute claim!(initial.access_token, claim)

      refresh_request =
        request(config,
          grant_type: "refresh_token",
          params: %{"refresh_token" => initial.refresh_token}
        )

      assert {:ok, refreshed, _events} = Token.issue(config, refresh_request)
      refute claim!(refreshed.access_token, claim)
    end

    test "an authenticated snapshot redeems without a host client_id callback" do
      config = device_config(client_id: nil)
      %{device_code: dc, user_code: uc} = issue_device_code(["read"])
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      request = %{device_request(config, dc) | request_client_id: "client-1"}

      assert {:ok, response, [%Event{client_id: "client-1"}]} = Token.issue(config, request)
      assert claim!(response.access_token, "client_id") == "client-1"
    end

    test "a consumed device_code cannot be redeemed twice and replay leaves the first redemption's refresh family live" do
      refresh_store = start_refresh_store()
      Attesto.RefreshStore.ETS.reset()

      config =
        device_config(
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end
        )

      %{device_code: dc, user_code: uc} = issue_device_code()
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      assert {:ok, %{refresh_token: refresh_token}, _} = Token.issue(config, device_request(config, dc))
      assert {:error, %OAuthError{error: :invalid_grant}, _} = Token.issue(config, device_request(config, dc))

      # RFC 8628 defines no replay revocation on device codes: the first redemption's refresh token still rotates.
      refresh_req = request(config, grant_type: "refresh_token", params: %{"refresh_token" => refresh_token})
      assert {:ok, %{refresh_token: successor}, _} = Token.issue(config, refresh_req)
      assert is_binary(successor) and successor != refresh_token
    end

    test "concurrent revoke_subject, revoke_session, and revoke_client during redemption leave no live refresh family" do
      refresh_store = start_refresh_store()

      for {label, revoke_fun} <- [
            {"subject", fn cfg -> AttestoPhoenix.Revocation.revoke_subject(cfg, "user-1") end},
            {"session", fn cfg -> AttestoPhoenix.Revocation.revoke_session(cfg, "sid-device-1") end},
            {"client", fn cfg -> AttestoPhoenix.Revocation.revoke_client(cfg, "client-1") end}
          ] do
        Attesto.DeviceCodeStore.ETS.reset()
        Attesto.RefreshStore.ETS.reset()
        parent = self()

        cfg_ref = :erlang.make_ref()

        config =
          device_config(
            refresh_store: refresh_store,
            issue_refresh_token?: fn _client, _scope -> true end,
            build_principal: fn client, subject, scope ->
              if cfg = Process.delete({:revocation_config, cfg_ref}) do
                send(parent, {:revoked, label, revoke_fun.(cfg)})
              end

              %{
                kind: "client",
                sub: "oc_" <> to_string(subject),
                scopes: scope,
                claims: %{"client_id" => Map.get(client, :id)}
              }
            end
          )

        Process.put({:revocation_config, cfg_ref}, config)

        %{device_code: dc, user_code: uc} = issue_device_code(["read"])

        :ok =
          Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{
            subject: "user-1",
            scope: ["read"],
            claims: %{"sid" => "sid-device-1"}
          })

        result = Token.issue(config, device_request(config, dc))

        assert_received {:revoked, ^label, {:ok, %{refresh_families: 1}}}
        assert {:error, %OAuthError{error: :invalid_grant}, _events} = result
        assert :ets.info(Attesto.RefreshStore.ETS, :size) == 0
      end
    end

    test "a lost consume race revokes the pre-issued refresh family" do
      refresh_store = start_refresh_store()
      Attesto.RefreshStore.ETS.reset()

      config =
        device_config(
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end,
          authorize_scope: fn _client, requested ->
            if hash = Process.delete(:consume_before_redeem) do
              {:ok, _} = Attesto.DeviceCodeStore.ETS.consume(hash, %{now: System.system_time(:second)})
            end

            {:ok, requested}
          end
        )

      %{device_code: dc, user_code: uc} = issue_device_code(["read"])
      :ok = Attesto.DeviceCode.approve(Attesto.DeviceCodeStore.ETS, uc, %{subject: "user-1", scope: ["read"]})

      Process.put(:consume_before_redeem, Attesto.Secret.hash(dc))

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(config, device_request(config, dc))
      assert :ets.info(Attesto.RefreshStore.ETS, :size) == 0
    end
  end

  describe "OID4VCI pre-authorized_code grant" do
    setup do
      start_supervised!(Attesto.PreAuthorizedCodeStore.ETS)
      Attesto.PreAuthorizedCodeStore.ETS.reset()
      :ok
    end

    defp pre_authorized_config(overrides \\ []) do
      config(
        [
          pre_authorized_code_store: Attesto.PreAuthorizedCodeStore.ETS,
          authorize_scope: fn _client, requested -> {:ok, requested} end
        ] ++ overrides
      )
    end

    defp issue_pre_authorized_code(opts \\ []) do
      attrs = %{
        subject: "user-1",
        credential_configuration_ids: ["UniversityDegreeCredential"],
        authorized_scopes: ["credential"],
        tx_code: Keyword.get(opts, :tx_code)
      }

      {:ok, code} = Attesto.PreAuthorizedCode.issue(Attesto.PreAuthorizedCodeStore.ETS, attrs, opts)
      code
    end

    defp pre_authorized_request(config, code, params \\ %{}, overrides \\ []) do
      request(
        config,
        Keyword.merge(
          [
            grant_type: @grant_pre_authorized_code,
            params: Map.put(params, "pre-authorized_code", code)
          ],
          overrides
        )
      )
    end

    test "redeems the offer and binds credential_configuration_ids into the access token" do
      config = pre_authorized_config()
      code = issue_pre_authorized_code()

      assert {:ok, response, [%Event{name: :token_issued, grant_type: "pre-authorized_code", subject: "user-1"}]} =
               Token.issue(config, pre_authorized_request(config, code))

      assert is_binary(response.access_token)
      assert response.scope == "credential"
      assert claim!(response.access_token, "sub") == "oc_user-1"
      assert claim!(response.access_token, "credential_configuration_ids") == ["UniversityDegreeCredential"]
    end

    test "refuses minting for a pairwise client even when client_grant_types lists the grant" do
      config =
        pre_authorized_config(
          client_redirect_uris: fn _client -> ["https://rp.example/cb"] end,
          client_subject_type: fn _client -> "pairwise" end,
          pairwise_subject_salt: String.duplicate("k", 32)
        )

      code = issue_pre_authorized_code()

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:error, %OAuthError{error: :unauthorized_client}, _events} =
                   Token.issue(config, pre_authorized_request(config, code))
        end)

      refute log =~ "token mint failed"
    end

    test "scope policy cannot exceed the credential offer's authorized scopes" do
      config =
        pre_authorized_config(authorize_scope: fn _client, _requested -> {:ok, ["credential", "admin"]} end)

      code = issue_pre_authorized_code()

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, pre_authorized_request(config, code))
    end

    test "an invalid code does not consume a deferred DPoP replay claim" do
      test_pid = self()

      config =
        pre_authorized_config(
          dpop_enabled: true,
          replay_check: fn _key, _ttl ->
            send(test_pid, :dpop_replay_claimed)
            :ok
          end
        )

      {proof, _jkt} = dpop_proof_and_jkt()
      public_client = Map.put(@client, :public?, true)

      request =
        pre_authorized_request(config, "unknown", %{},
          client: public_client,
          client_auth_method: :none,
          sender_constraint_input: %{
            dpop_proof: proof,
            mtls_cert_der: nil,
            http_uri: "https://issuer.example/oauth/token",
            http_method: "POST"
          }
        )

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(config, request)
      refute_received :dpop_replay_claimed
    end

    test "a public client with no client authentication may redeem the grant" do
      config = pre_authorized_config()
      code = issue_pre_authorized_code()
      public_client = Map.put(@client, :public?, true)

      request =
        pre_authorized_request(config, code, %{},
          client: public_client,
          client_auth_method: :none
        )

      assert {:ok, response, _events} = Token.issue(config, request)
      assert response.scope == "credential"
    end

    test "an unknown or expired code returns invalid_grant" do
      config = pre_authorized_config()

      assert {:error, %OAuthError{error: :invalid_grant}, _events} =
               Token.issue(config, pre_authorized_request(config, "unknown"))

      expired = issue_pre_authorized_code(ttl: 1, now: System.system_time(:second) - 10)

      assert {:error, %OAuthError{error: :invalid_grant}, _events} =
               Token.issue(config, pre_authorized_request(config, expired))
    end

    test "transaction-code failures return invalid_grant and a correct code succeeds" do
      config = pre_authorized_config()

      required = issue_pre_authorized_code(tx_code: "1234")

      assert {:error, %OAuthError{error: :invalid_grant, error_description: "transaction code required"}, _events} =
               Token.issue(config, pre_authorized_request(config, required))

      wrong = issue_pre_authorized_code(tx_code: "1234")

      assert {:error, %OAuthError{error: :invalid_grant, error_description: "transaction code mismatch"}, _events} =
               Token.issue(config, pre_authorized_request(config, wrong, %{"tx_code" => "9999"}))

      correct = issue_pre_authorized_code(tx_code: "1234")

      assert {:ok, response, _events} =
               Token.issue(config, pre_authorized_request(config, correct, %{"tx_code" => "1234"}))

      assert response.scope == "credential"
    end

    test "a redeemed code cannot be used twice" do
      config = pre_authorized_config()
      code = issue_pre_authorized_code()

      assert {:ok, _response, _events} = Token.issue(config, pre_authorized_request(config, code))

      assert {:error, %OAuthError{error: :invalid_grant}, _events} =
               Token.issue(config, pre_authorized_request(config, code))
    end

    test "grant_types_supported is enabled by the configured store" do
      assert @grant_pre_authorized_code in Config.grant_types_supported(pre_authorized_config())
      refute @grant_pre_authorized_code in Config.grant_types_supported(config())
    end

    test "a missing store reports an unsupported grant" do
      config = config(grant_types_supported: [@grant_pre_authorized_code])

      assert {:error, %OAuthError{error: :unsupported_grant_type}, _events} =
               Token.issue(config, pre_authorized_request(config, "unknown"))
    end
  end

  describe "CIBA grant (OpenID Connect CIBA Core 1.0 §10.1 / §11)" do
    setup do
      start_supervised!(Attesto.CIBAStore.ETS)
      Attesto.CIBAStore.ETS.reset()
      :ok
    end

    defp ciba_config(overrides \\ []) do
      config(
        [
          ciba_store: Attesto.CIBAStore.ETS,
          ciba: [enabled: true, interval_seconds: 0],
          # Required by config validation when CIBA is enabled (the token
          # endpoint itself never calls it - it is the backchannel endpoint's).
          authenticate_ciba_user: fn _request -> {:ok, "user-1"} end,
          replay_check: fn _key, _ttl -> :ok end,
          authorize_scope: fn _client, requested -> {:ok, requested} end
        ] ++ overrides
      )
    end

    defp issue_ciba(scope \\ ["openid"], opts \\ []) do
      req = %Attesto.CIBA.Request{
        client_id: "client-1",
        delivery_mode: :poll,
        hint: {:login_hint, "alice@example.test"},
        scope: scope
      }

      {:ok, issued} = Attesto.CIBA.issue(Attesto.CIBAStore.ETS, req, %{subject: "user-1"}, opts)
      issued
    end

    defp issue_ciba_with_resource(resource, scope \\ ["openid"], opts \\ []) do
      req = %Attesto.CIBA.Request{
        client_id: "client-1",
        delivery_mode: :poll,
        hint: {:login_hint, "alice@example.test"},
        resource: resource,
        scope: scope
      }

      {:ok, issued} =
        Attesto.CIBA.issue(
          Attesto.CIBAStore.ETS,
          req,
          %{subject: "user-1", resource: resource},
          opts
        )

      issued
    end

    defp ciba_request(config, auth_req_id) do
      request(config,
        grant_type: "urn:openid:params:grant-type:ciba",
        params: %{"auth_req_id" => auth_req_id}
      )
    end

    test "pending → authorization_pending (NOT invalid_grant)" do
      config = ciba_config()
      %{auth_req_id: arid} = issue_ciba()

      assert {:error, %OAuthError{error: :authorization_pending}, _} = Token.issue(config, ciba_request(config, arid))
    end

    test "scope policy cannot exceed the approved CIBA grant" do
      config = ciba_config(authorize_scope: fn _client, _requested -> {:ok, ["openid", "admin"]} end)
      %{auth_req_id: auth_req_id} = issue_ciba(["openid"])
      {:ok, _grant} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, auth_req_id, %{subject: "user-1"})

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, ciba_request(config, auth_req_id))
    end

    test "token-time resource selection narrows the CIBA access token while the refresh token keeps the grant" do
      accounts = "https://api.example.com/accounts"
      payments = "https://api.example.com/payments"

      config =
        ciba_config(
          resource_indicators: [allowed_resources: [accounts, payments]],
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end
        )

      %{auth_req_id: auth_req_id} = issue_ciba_with_resource([accounts, payments])
      {:ok, _grant} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, auth_req_id, %{subject: "user-1"})

      token_request =
        %{ciba_request(config, auth_req_id) | params: %{"auth_req_id" => auth_req_id, "resource" => accounts}}

      assert {:ok, initial, _events} = Token.issue(config, token_request)
      assert aud!(initial.access_token) == accounts
      # RFC 8707 §2.2: the refresh token stays bound to the full approved grant.
      assert refresh_record!(initial.refresh_token).data.resource == [accounts, payments]

      payments_refresh =
        %{
          grant_id_refresh_request(config, initial.refresh_token)
          | params: %{"refresh_token" => initial.refresh_token, "resource" => payments}
        }

      assert {:ok, refreshed, _events} = Token.issue(config, payments_refresh)
      assert aud!(refreshed.access_token) == payments
      assert refresh_record!(refreshed.refresh_token).data.resource == [accounts, payments]

      assert {:ok, full, _events} =
               Token.issue(config, grant_id_refresh_request(config, refreshed.refresh_token))

      assert aud!(full.access_token) == [accounts, payments]

      widening_refresh =
        %{
          grant_id_refresh_request(config, full.refresh_token)
          | params: %{"refresh_token" => full.refresh_token, "resource" => "https://api.example.com/other"}
        }

      assert {:error, %OAuthError{error: :invalid_target}, _events} =
               Token.issue(config, widening_refresh)
    end

    test "token-time resource selection cannot widen the CIBA grant" do
      bound = "https://api.example.com/accounts"
      outside = "https://api.example.com/payments"
      config = ciba_config(resource_indicators: [allowed_resources: [bound, outside]])

      %{auth_req_id: auth_req_id} = issue_ciba_with_resource([bound])
      {:ok, _grant} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, auth_req_id, %{subject: "user-1"})

      token_request =
        %{ciba_request(config, auth_req_id) | params: %{"auth_req_id" => auth_req_id, "resource" => outside}}

      assert {:error, %OAuthError{error: :invalid_target}, _events} = Token.issue(config, token_request)
    end

    test "denied → access_denied" do
      config = ciba_config()
      %{auth_req_id: arid} = issue_ciba()
      {:ok, _} = Attesto.CIBA.deny(Attesto.CIBAStore.ETS, arid)

      assert {:error, %OAuthError{error: :access_denied}, _} = Token.issue(config, ciba_request(config, arid))
    end

    test "expired → expired_token" do
      config = ciba_config()
      # Issue with a 1s lifetime already elapsed at redemption.
      %{auth_req_id: arid} = issue_ciba(["openid"], expires_in: 1, now: System.system_time(:second) - 10)

      assert {:error, %OAuthError{error: :expired_token}, _} = Token.issue(config, ciba_request(config, arid))
    end

    test "an unknown auth_req_id → invalid_grant" do
      config = ciba_config()
      assert {:error, %OAuthError{error: :invalid_grant}, _} = Token.issue(config, ciba_request(config, "nope"))
    end

    test "approved → mints an access token AND an ID Token carrying acr/auth_time" do
      config = ciba_config()
      %{auth_req_id: arid} = issue_ciba(["openid", "profile"])
      auth_time = System.system_time(:second)

      {:ok, _} =
        Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{
          subject: "user-1",
          acr: "urn:mace:incommon:iap:silver",
          scope: ["openid", "profile"],
          auth_time: auth_time
        })

      assert {:ok, response, [%Event{name: :token_issued, grant_type: "ciba", subject: "user-1"}]} =
               Token.issue(config, ciba_request(config, arid))

      assert is_binary(response.access_token)
      assert is_binary(response.id_token)
      assert response.scope == "openid profile"
      # OIDC Core §2: the ID Token carries the authenticated subject + auth ctx.
      assert claim!(response.id_token, "sub") == "user-1"
      assert claim!(response.id_token, "acr") == "urn:mace:incommon:iap:silver"
      assert claim!(response.id_token, "auth_time") == auth_time
      # RFC 9470: the access token carries acr for step-up enforcement.
      assert claim!(response.access_token, "acr") == "urn:mace:incommon:iap:silver"
    end

    test "initial and refreshed access tokens omit the configured authorization grant ID claim" do
      claim = "https://api.example.com/claims/oauth_grant_id"

      config =
        ciba_config(
          refresh_store: start_refresh_store(),
          issue_refresh_token?: fn _client, _scope -> true end,
          authorization_grant_id_claim: claim
        )

      %{auth_req_id: arid} = issue_ciba(["openid"])
      {:ok, _} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{subject: "user-1", scope: ["openid"]})

      assert {:ok, initial, _events} = Token.issue(config, ciba_request(config, arid))
      assert is_binary(initial.refresh_token)
      refute claim!(initial.access_token, claim)

      refresh_request =
        request(config,
          grant_type: "refresh_token",
          params: %{"refresh_token" => initial.refresh_token}
        )

      assert {:ok, refreshed, _events} = Token.issue(config, refresh_request)
      refute claim!(refreshed.access_token, claim)
    end

    test "an authenticated snapshot binds CIBA access and ID Tokens without a host callback" do
      config = ciba_config(client_id: nil)
      %{auth_req_id: arid} = issue_ciba(["openid"])
      {:ok, _} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{subject: "user-1", scope: ["openid"]})

      request = %{ciba_request(config, arid) | request_client_id: "client-1"}

      assert {:ok, response, [%Event{client_id: "client-1"}]} = Token.issue(config, request)
      assert claim!(response.access_token, "client_id") == "client-1"
      assert claim!(response.id_token, "aud") == "client-1"
    end

    test "a consumed auth_req_id cannot be redeemed twice and replay leaves the first redemption's refresh family live" do
      refresh_store = start_refresh_store()
      Attesto.RefreshStore.ETS.reset()

      config =
        ciba_config(
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end
        )

      %{auth_req_id: arid} = issue_ciba()
      {:ok, _} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{subject: "user-1", scope: ["openid"]})

      assert {:ok, %{refresh_token: refresh_token}, _} = Token.issue(config, ciba_request(config, arid))
      assert {:error, %OAuthError{error: :invalid_grant}, _} = Token.issue(config, ciba_request(config, arid))

      # CIBA Core 1.0 defines no replay revocation on auth_req_id: the first redemption's refresh token still rotates.
      refresh_req = request(config, grant_type: "refresh_token", params: %{"refresh_token" => refresh_token})
      assert {:ok, %{refresh_token: successor}, _} = Token.issue(config, refresh_req)
      assert is_binary(successor) and successor != refresh_token
    end

    test "a different client cannot redeem another client's auth_req_id → invalid_grant" do
      config = ciba_config()
      %{auth_req_id: arid} = issue_ciba()
      {:ok, _} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{subject: "user-1", scope: ["openid"]})

      # A request authenticated as a different client (client_id "client-2").
      other =
        request(config,
          grant_type: "urn:openid:params:grant-type:ciba",
          params: %{"auth_req_id" => arid},
          client: %{id: "client-2", public?: false}
        )

      assert {:error, %OAuthError{error: :invalid_grant}, _} = Token.issue(config, other)
    end

    test "concurrent revoke_subject, revoke_session, and revoke_client during redemption leave no live refresh family" do
      refresh_store = start_refresh_store()

      for {label, revoke_fun} <- [
            {"subject", fn cfg -> AttestoPhoenix.Revocation.revoke_subject(cfg, "user-1") end},
            {"session", fn cfg -> AttestoPhoenix.Revocation.revoke_session(cfg, "sid-ciba-1") end},
            {"client", fn cfg -> AttestoPhoenix.Revocation.revoke_client(cfg, "client-1") end}
          ] do
        Attesto.CIBAStore.ETS.reset()
        Attesto.RefreshStore.ETS.reset()
        parent = self()

        cfg_ref = :erlang.make_ref()

        config =
          ciba_config(
            refresh_store: refresh_store,
            issue_refresh_token?: fn _client, _scope -> true end,
            build_principal: fn client, subject, scope ->
              if cfg = Process.delete({:revocation_config, cfg_ref}) do
                send(parent, {:revoked, label, revoke_fun.(cfg)})
              end

              %{
                kind: "client",
                sub: "oc_" <> to_string(subject),
                scopes: scope,
                claims: %{"client_id" => Map.get(client, :id)}
              }
            end
          )

        Process.put({:revocation_config, cfg_ref}, config)

        %{auth_req_id: arid} = issue_ciba(["openid"])

        {:ok, _} =
          Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{
            subject: "user-1",
            scope: ["openid"],
            claims: %{"sid" => "sid-ciba-1"}
          })

        result = Token.issue(config, ciba_request(config, arid))

        assert_received {:revoked, ^label, {:ok, %{refresh_families: 1}}}
        assert {:error, %OAuthError{error: :invalid_grant}, _events} = result
        assert :ets.info(Attesto.RefreshStore.ETS, :size) == 0
      end
    end

    test "a lost consume race revokes the pre-issued CIBA refresh family" do
      refresh_store = start_refresh_store()
      Attesto.RefreshStore.ETS.reset()

      config =
        ciba_config(
          refresh_store: refresh_store,
          issue_refresh_token?: fn _client, _scope -> true end,
          authorize_scope: fn _client, requested ->
            if hash = Process.delete(:consume_ciba_before_redeem) do
              {:ok, _} = Attesto.CIBAStore.ETS.consume(hash, %{now: System.system_time(:second)})
            end

            {:ok, requested}
          end
        )

      %{auth_req_id: arid} = issue_ciba(["openid"])
      {:ok, _} = Attesto.CIBA.approve(Attesto.CIBAStore.ETS, arid, %{subject: "user-1", scope: ["openid"]})

      Process.put(:consume_ciba_before_redeem, Attesto.Secret.hash(arid))

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(config, ciba_request(config, arid))
      assert :ets.info(Attesto.RefreshStore.ETS, :size) == 0
    end
  end

  describe "token exchange grant (RFC 8693)" do
    test "invalid subject scope tokens grant no authority during exchange" do
      config = config()
      assert {:ok, subject, _events} = Token.issue(config, request(config, params: %{"scope" => "read"}))
      [header, payload, _signature] = String.split(subject.access_token, ".")
      decode = fn part -> part |> Base.url_decode64!(padding: false) |> JSON.decode!() end
      claims = Map.put(decode.(payload), "scope", "read invalid\tscope")
      token = Attesto.JWS.sign_compact(@signing_pem, decode.(header), claims)

      params = %{
        "subject_token" => token,
        "subject_token_type" => @subject_token_type_access_token
      }

      exchange = request(config, grant_type: @grant_token_exchange, params: Map.put(params, "scope", "read"))
      assert {:error, %OAuthError{error: :invalid_scope}, _events} = Token.issue(config, exchange)

      exchange = request(config, grant_type: @grant_token_exchange, params: params)
      assert {:ok, response, _events} = Token.issue(config, exchange)
      assert Attesto.ResourceContext.scopes(%{"scope" => claim!(response.access_token, "scope")}) == []
      assert claim!(response.access_token, "scope") in [nil, ""]
    end

    test "refuses minting for a pairwise client even when client_grant_types lists the grant" do
      subject_config = config()
      subject_request = request(subject_config, params: %{"scope" => "read"})
      assert {:ok, subject_response, _events} = Token.issue(subject_config, subject_request)

      pairwise_config =
        config(
          client_redirect_uris: fn _client -> ["https://rp.example/cb"] end,
          client_subject_type: fn _client -> "pairwise" end,
          pairwise_subject_salt: String.duplicate("k", 32)
        )

      exchange_request =
        request(pairwise_config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      log =
        ExUnit.CaptureLog.capture_log(fn ->
          assert {:error, %OAuthError{error: :unauthorized_client}, _events} =
                   Token.issue(pairwise_config, exchange_request)
        end)

      refute log =~ "mint failed"
    end

    test "a token contained after authorization-code reuse cannot be exchanged" do
      config = config(code_store: RevokedAccessTokenStore)
      subject_request = request(config, params: %{"scope" => "read"})
      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)
      Process.put({RevokedAccessTokenStore, :jti}, claim!(subject_response.access_token, "jti"))

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:error, %OAuthError{error: :invalid_grant}, _events} = Token.issue(config, exchange_request)
    end

    test "an exchanged token cannot outlive a deliberately short-lived subject token" do
      config = config()
      now = Attesto.NumericDate.now([])

      assert {:ok, %{access_token: subject_token}} =
               Attesto.Token.mint(
                 Config.to_attesto_config(config),
                 %{
                   kind: "client",
                   sub: "oc_client-1",
                   scopes: ["read"],
                   claims: %{"client_id" => "client-1"}
                 },
                 now: now,
                 lifetime: 30
               )

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:ok, response, _events} = Token.issue(config, exchange_request)
      assert claim!(response.access_token, "exp") <= claim!(subject_token, "exp")
      assert response.expires_in <= 30
    end

    test "a token_exchange token_issued event carries bearer sender metadata" do
      config = config()
      subject_request = request(config, params: %{"scope" => "read write"})
      assert {:ok, subject_response, [%Event{name: :token_issued}]} = Token.issue(config, subject_request)

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:ok, response, [%Event{name: :token_issued} = event]} =
               Token.issue(config, exchange_request)

      # The exchanged token's resource owner is the subject token's `sub`.
      assert event.subject == claim!(subject_response.access_token, "sub")
      assert response.token_type == "Bearer"
      assert response.issued_token_type == @subject_token_type_access_token
      assert response.scope == "read"
      assert aud!(response.access_token) == config.audience
      assert event.grant_type == "token_exchange"

      assert event.metadata == %{
               client_ip: "203.0.113.7",
               token_type: "Bearer",
               sender_constraint: :none,
               cnf: nil
             }
    end

    test "exchange drops grant-bound credential entitlements but preserves ordinary custom claims" do
      config =
        config(
          build_principal: fn client, subject, scope ->
            %{
              kind: "client",
              sub: ensure_sub(subject),
              scopes: scope,
              claims: %{
                "client_id" => client.id,
                "credential_configuration_ids" => ["UniversityDegreeCredential"],
                "tenant_id" => "tenant-7"
              }
            }
          end
        )

      subject_request = request(config, params: %{"scope" => "read"})
      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      assert claim!(subject_response.access_token, "credential_configuration_ids") ==
               ["UniversityDegreeCredential"]

      assert claim!(subject_response.access_token, "tenant_id") == "tenant-7"

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:ok, exchanged, _events} = Token.issue(config, exchange_request)
      refute claim!(exchanged.access_token, "credential_configuration_ids")
      assert claim!(exchanged.access_token, "tenant_id") == "tenant-7"
    end

    test "scope policy cannot widen the subject token or replace the requested subset" do
      base_config = config()
      subject_request = request(base_config, params: %{"scope" => "read write"})
      assert {:ok, subject_response, _} = Token.issue(base_config, subject_request)

      exchange = fn granted ->
        exchange_config = config(authorize_scope: fn _client, _requested -> {:ok, granted} end)

        request(exchange_config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )
        |> then(&Token.issue(exchange_config, &1))
      end

      assert {:error, %OAuthError{error: :invalid_scope}, _} = exchange.(["write"])
      assert {:error, %OAuthError{error: :invalid_scope}, _} = exchange.(["admin"])
    end

    test "RFC 8707: token exchange cannot widen audience beyond the subject token" do
      a = "https://api.example/a"
      b = "https://api.example/b"
      config = config(resource_indicators: [allowed_resources: [a, b]])

      # A normal RFC 8707 subject token carries only resource A. Subject-token
      # verification must recognize that trusted audience before enforcing that
      # an exchange cannot widen it to resource B.
      subject_request = request(config, params: %{"scope" => "read", "resource" => a})

      assert {:ok, subject_response, _} = Token.issue(config, subject_request)

      exchange = fn resource ->
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read",
            "resource" => resource
          }
        )
      end

      # A is within the subject token's aud → honored.
      assert {:ok, ok_response, _} = Token.issue(config, exchange.(a))
      assert aud!(ok_response.access_token) == a

      # Omitting resource preserves the subject token's audience instead of
      # silently falling back to the server default.
      inherited =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:ok, inherited_response, _} = Token.issue(config, inherited)
      assert aud!(inherited_response.access_token) == a

      # B is an allow-listed server resource but NOT in the subject token's aud,
      # so exchanging for it would widen authority — refused.
      assert {:error, %OAuthError{error: :invalid_target}, _} = Token.issue(config, exchange.(b))
    end

    test "an inherited subject audience is re-authorized for the exchanger" do
      resource = "https://api.example/client-1-only"
      subject_client = %{id: "client-1", public?: false}
      exchanger = %{id: "client-2", public?: false}

      config =
        config(
          load_client: fn
            "client-1" -> {:ok, subject_client}
            "client-2" -> {:ok, exchanger}
            _other -> {:error, :not_found}
          end,
          resource_indicators: [
            allowed_resources_for: fn
              %{id: "client-1"} -> [resource]
              _other -> []
            end
          ]
        )

      subject_request =
        request(config,
          client: subject_client,
          request_client_id: "client-1",
          params: %{"scope" => "read", "resource" => resource}
        )

      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      exchange_request =
        request(config,
          client: exchanger,
          request_client_id: "client-2",
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:error, %OAuthError{error: :invalid_target}, _events} = Token.issue(config, exchange_request)
    end

    test "omitting resource preserves a subject token's complete audience array" do
      a = "https://api.example/a"
      b = "https://api.example/b"
      config = config(resource_indicators: [allowed_resources: [a, b]])

      subject_request = request(config, params: %{"scope" => "read", "resource" => [a, b]})
      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read"
          }
        )

      assert {:ok, response, _events} = Token.issue(config, exchange_request)
      assert aud!(response.access_token) == [a, b]
    end

    test "an exchanged token identifies the authenticated exchanger, not the subject-token client" do
      resource = "https://api.example/exchange"
      subject_client = %{id: "client-1", public?: false}
      exchanger = %{id: "client-2", public?: false}

      config =
        config(
          load_client: fn
            "client-1" -> {:ok, subject_client}
            "client-2" -> {:ok, exchanger}
            _other -> {:error, :not_found}
          end,
          resource_indicators: [allowed_resources_for: fn _client -> [resource] end]
        )

      subject_request =
        request(config,
          client: subject_client,
          request_client_id: "client-1",
          params: %{"scope" => "read", "resource" => resource}
        )

      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)
      assert claim!(subject_response.access_token, "client_id") == "client-1"
      subject_exp = claim!(subject_response.access_token, "exp")

      exchange_request =
        request(config,
          client: exchanger,
          request_client_id: "client-2",
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "scope" => "read",
            "resource" => resource
          }
        )

      assert {:ok, response, _events} = Token.issue(config, exchange_request)
      assert claim!(response.access_token, "client_id") == "client-2"
      assert claim!(response.access_token, "exp") <= subject_exp

      assert claim!(response.access_token, "act") == %{
               "sub" => "client-2",
               "act" => %{"sub" => "client-1"}
             }

      assert {:ok, %{"client_id" => "client-2", "aud" => ^resource}} =
               Attesto.Token.verify(Config.to_attesto_config(config), response.access_token,
                 trusted_audiences: AttestoPhoenix.ResourceAudiencePolicy.resolver(config)
               )
    end
  end

  describe "identity chaining Domain A (RFC 10092)" do
    @grant_jwt_bearer "urn:ietf:params:oauth:grant-type:jwt-bearer"
    @token_type_jwt "urn:ietf:params:oauth:token-type:jwt"
    @token_type_id_jag "urn:ietf:params:oauth:token-type:id-jag"

    defp jwks_from_pem(pem) do
      {_kty, pub} = pem |> JOSE.JWK.from_pem() |> JOSE.JWK.to_public_map()
      %{"keys" => [Map.merge(pub, %{"kid" => JOSE.JWK.thumbprint(JOSE.JWK.from_pem(pem)), "use" => "sig"})]}
    end

    test "refuses requested_token_type=jwt when identity chaining is disabled (default)" do
      config = config()
      subject_request = request(config, params: %{"scope" => "read"})
      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      exchange_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => @token_type_jwt,
            "audience" => "https://as-b.example"
          }
        )

      assert {:error, %OAuthError{error: :invalid_request}, _events} = Token.issue(config, exchange_request)
    end

    test "rejects unpermitted audience, missing target, and exceeded scope" do
      domain_b = "https://as-b.example"
      config = config(identity_chaining: [enabled: true, allowed_audiences: [domain_b]])
      subject_request = request(config, params: %{"scope" => "read"})
      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      bad_aud =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => @token_type_jwt,
            "audience" => "https://untrusted.example"
          }
        )

      assert {:error, %OAuthError{error: :invalid_target}, _events} = Token.issue(config, bad_aud)

      missing_target =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => @token_type_jwt
          }
        )

      assert {:error, %OAuthError{error: :invalid_target}, _events} = Token.issue(config, missing_target)

      wide_scope =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => @token_type_jwt,
            "audience" => domain_b,
            "scope" => "read admin"
          }
        )

      assert {:error, %OAuthError{error: :invalid_scope}, _events} = Token.issue(config, wide_scope)
    end

    test "draft-17 request omitting requested_token_type dispatches via resource targeting AS B and mints typ=JWT" do
      domain_b = "https://as-b.example"
      local_resource = "https://api.example.com/resource"

      config =
        config(
          load_client: fn
            "client-1" -> {:ok, %{id: "client-1", public?: false}}
            _other -> {:error, :not_found}
          end,
          resource_indicators: [allowed_resources_for: fn _client -> [local_resource] end],
          identity_chaining: [
            enabled: true,
            allowed_audiences: [domain_b],
            assertion_lifetime_seconds: 45
          ]
        )

      subject_request =
        request(config,
          params: %{"scope" => "read", "resource" => local_resource}
        )

      assert {:ok, subject_response, _events} = Token.issue(config, subject_request)

      # Omitted requested_token_type with resource naming Domain B AS (draft-17 Figure 2).
      chaining_request =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "resource" => domain_b,
            "scope" => "read"
          }
        )

      assert {:ok, chaining_response, _events} = Token.issue(config, chaining_request)
      assert chaining_response.token_type == "N_A"
      assert chaining_response.issued_token_type == @token_type_jwt
      assert {:ok, %{"typ" => "JWT"}} = Attesto.JWS.peek_json(chaining_response.access_token, :protected)
      assert {:ok, %{"aud" => ^domain_b}} = Attesto.JWS.peek_json(chaining_response.access_token, :payload)

      # Omitted requested_token_type with a local resource or unlisted audience still takes normal RFC 8693 exchange.
      local_exchange =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "resource" => local_resource,
            "scope" => "read"
          }
        )

      assert {:ok, local_response, _events} = Token.issue(config, local_exchange)
      assert local_response.token_type == "Bearer"
      assert local_response.issued_token_type == @subject_token_type_access_token

      unlisted_audience_exchange =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "audience" => "other-logical-service",
            "scope" => "read"
          }
        )

      assert {:ok, unlisted_response, _events} = Token.issue(config, unlisted_audience_exchange)
      assert unlisted_response.token_type == "Bearer"
      assert unlisted_response.issued_token_type == @subject_token_type_access_token
    end

    test "round-trips a Domain A ID-JAG into Domain B jwt-bearer token issuance" do
      domain_b = "https://as-b.example"
      domain_b_resource = "https://mcp-b.example/api"

      domain_a_config =
        config(
          identity_chaining: [
            enabled: true,
            allowed_audiences: [domain_b],
            requested_token_types: [@token_type_jwt, @token_type_id_jag],
            assertion_lifetime_seconds: 45
          ]
        )

      subject_request = request(domain_a_config, params: %{"scope" => "mcp.read mcp.write"})
      assert {:ok, subject_response, _events} = Token.issue(domain_a_config, subject_request)

      domain_a_exchange =
        request(domain_a_config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject_response.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => @token_type_id_jag,
            "audience" => domain_b,
            "resource" => domain_b_resource,
            "scope" => "mcp.read"
          }
        )

      assert {:ok, chaining_response, _events} = Token.issue(domain_a_config, domain_a_exchange)
      assert chaining_response.token_type == "N_A"
      assert chaining_response.issued_token_type == @token_type_id_jag
      assert {:ok, %{"typ" => "oauth-id-jag+jwt"}} = Attesto.JWS.peek_json(chaining_response.access_token, :protected)
      assert chaining_response.expires_in <= 45
      refute Map.has_key?(chaining_response, :refresh_token)

      # Trust Domain B verifies Domain A's ID-JAG and mints a Domain B access token.
      domain_b_config =
        config(
          issuer: domain_b,
          audience: domain_b_resource,
          replay_check: fn _key, _ttl -> :ok end,
          jwt_bearer: [
            enabled: true,
            issuers: %{@issuer => %{jwks: jwks_from_pem(@signing_pem)}}
          ],
          resolve_jwt_bearer_subject: fn %{"sub" => sub} -> {:ok, "local:" <> sub} end
        )

      domain_b_request =
        request(domain_b_config,
          grant_type: @grant_jwt_bearer,
          params: %{
            "grant_type" => @grant_jwt_bearer,
            "assertion" => chaining_response.access_token,
            "resource" => domain_b_resource,
            "scope" => "mcp.read"
          }
        )

      assert {:ok, domain_b_response, _events} = Token.issue(domain_b_config, domain_b_request)
      assert domain_b_response.token_type == "Bearer"
      assert domain_b_response.scope == "mcp.read"
      refute Map.has_key?(domain_b_response, :refresh_token)

      assert {:ok, %{"sub" => "oc_local:oc_client-1", "aud" => ^domain_b_resource}} =
               Attesto.Token.verify(Config.to_attesto_config(domain_b_config), domain_b_response.access_token,
                 trusted_audiences: [domain_b_resource]
               )
    end
  end

  describe "denials (RFC 6749 §5.2)" do
    test "a populated authenticated snapshot is never recomputed for denial audit" do
      test_pid = self()

      config =
        config(
          client_id: fn _client ->
            send(test_pid, :client_id_callback_invoked)
            "relabeled-client"
          end
        )

      request =
        request(config,
          request_client_id: "client-1",
          grant_type: "password",
          params: %{"scope" => "read"}
        )

      assert {:error, %OAuthError{}, [%Event{client_id: "client-1", metadata: %{client_id: "client-1"}}]} =
               Token.issue(config, request)

      refute_received :client_id_callback_invoked
    end

    test "an unsupported grant type returns an OAuthError and a :token_denied event" do
      config = config()
      request = request(config, grant_type: "password", params: %{"scope" => "read"})

      assert {:error, %OAuthError{error: :unsupported_grant_type, status: 400}, events} =
               Token.issue(config, request)

      assert [%Event{name: :token_denied} = event] = events
      assert event.client_id == "client-1"
      assert event.grant_type == "password"
      assert event.scope == "read"
      assert event.result == "unsupported_grant_type"
      assert event.metadata.client_id == "client-1"
      assert event.metadata.reason == :unsupported_grant_type
      assert event.metadata.error == "unsupported_grant_type"
      assert event.metadata.http_status == 400
      assert event.metadata.client_ip == "203.0.113.7"
      assert event.metadata.token_type == "Bearer"
      assert event.metadata.sender_constraint == :none
      assert event.metadata.cnf == nil
    end

    test "the protocol injects the authenticated client_id when the principal builder omits it" do
      authenticated_client_id = "authenticated-client"

      config =
        config(
          client_id: nil,
          build_principal: fn _client, subject, scope ->
            %{kind: "client", sub: ensure_sub(subject), scopes: scope, claims: %{}}
          end
        )

      request =
        request(config,
          params: %{"scope" => "read"},
          request_client_id: authenticated_client_id
        )

      assert {:ok, response, _events} = Token.issue(config, request)
      assert claim!(response.access_token, "client_id") == authenticated_client_id
    end

    test "a principal builder cannot replace the authenticated client_id" do
      config =
        config(
          build_principal: fn _client, subject, scope ->
            %{
              kind: "client",
              sub: ensure_sub(subject),
              scopes: scope,
              claims: %{"client_id" => "different-client"}
            }
          end
        )

      request = request(config, params: %{"scope" => "read"}, request_client_id: "authenticated-client")

      assert {:error, %OAuthError{error: :invalid_request}, _events} = Token.issue(config, request)
    end

    test "a three-argument scope policy receives the resolved resources and may answer invalid_target" do
      test_pid = self()
      resource = "https://issuer.example"

      config =
        config(
          authorize_scope: fn _client, requested, resources ->
            send(test_pid, {:scope_policy, requested, resources})
            if requested == ["admin"], do: {:error, :invalid_target}, else: {:ok, requested}
          end
        )

      assert {:ok, _response, _events} =
               Token.issue(config, request(config, params: %{"scope" => "read", "resource" => resource}))

      assert_received {:scope_policy, ["read"], [^resource]}

      assert {:error, %OAuthError{error: :invalid_target}, [event]} =
               Token.issue(config, request(config, params: %{"scope" => "admin", "resource" => resource}))

      assert event.result == "invalid_target"
    end

    test "an invalid scope decision (RFC 6749 §5.2) surfaces invalid_scope" do
      config = config(authorize_scope: fn _client, _requested -> {:error, :invalid_scope} end)
      request = request(config, params: %{"scope" => "admin"})

      assert {:error, %OAuthError{error: :invalid_scope}, [event]} = Token.issue(config, request)
      assert event.name == :token_denied
      assert event.result == "invalid_scope"
      assert event.scope == "admin"
      assert event.metadata.client_id == "client-1"
      assert event.metadata.reason == :invalid_scope
      assert event.metadata.token_type == "Bearer"
      assert event.metadata.sender_constraint == :none
      assert event.metadata.cnf == nil
    end

    test "the built-in policy grants only scopes in the effective OIDC catalog" do
      config = config(authorize_scope: nil, scopes_supported: ["profile"])

      assert {:ok, response, _events} =
               Token.issue(config, request(config, params: %{"scope" => "openid profile"}))

      assert claim!(response.access_token, "scope") == "openid profile"

      assert {:error, %OAuthError{error: :invalid_scope}, _events} =
               Token.issue(config, request(config, params: %{"scope" => "unknown"}))
    end

    test "an unexpected scope-policy failure is not converted to a client error" do
      config = config(authorize_scope: fn _client, _requested -> {:error, :store_unavailable} end)
      request = request(config, params: %{"scope" => "read"})

      error =
        assert_raise RuntimeError, fn ->
          Token.issue(config, request)
        end

      assert Exception.message(error) ==
               "AttestoPhoenix.Config :authorize_scope callback violated its return contract"

      refute Exception.message(error) =~ "store_unavailable"
    end

    test "the request-derived client_id is the denial fallback when no :client_id callback" do
      config = config(client_id: nil)

      request =
        request(config,
          grant_type: "password",
          request_client_id: "from-request"
        )

      assert {:error, %OAuthError{}, [event]} = Token.issue(config, request)
      assert event.client_id == "from-request"
    end
  end

  describe "registered grant types (RFC 6749 §4)" do
    test "a CIMD client is limited by its document grant_types" do
      client = %CIMDClient{
        metadata: %{
          "client_id" => "https://wallet.example/client.json",
          "grant_types" => ["refresh_token"]
        }
      }

      config = config()

      request =
        request(config,
          client: client,
          client_auth_method: :none,
          request_client_id: client.metadata["client_id"],
          grant_type: "authorization_code"
        )

      assert {:error, %OAuthError{error: :unsupported_grant_type}, _events} = Token.issue(config, request)
    end

    test "a grant the client is not registered for is rejected before dispatch" do
      config = config(client_grant_types: fn _client -> ["authorization_code"] end)
      request = request(config, grant_type: "client_credentials")

      assert {:error, %OAuthError{error: :unsupported_grant_type}, [event]} =
               Token.issue(config, request)

      assert event.name == :token_denied
    end

    test "a registered grant proceeds to dispatch and mints a token" do
      config = config(client_grant_types: fn _client -> ["client_credentials"] end)
      request = request(config, params: %{"scope" => "read"})

      assert {:ok, %{access_token: token}, [%Event{name: :token_issued}]} =
               Token.issue(config, request)

      assert is_binary(token)
    end

    test "without a per-client list, grants with no resource owner approval are refused" do
      for callback <- [nil, fn _client -> nil end],
          grant_type <- [
            "client_credentials",
            @grant_token_exchange,
            "urn:ietf:params:oauth:grant-type:jwt-bearer"
          ] do
        config =
          config(
            client_grant_types: callback,
            grant_types_supported: @registered_grants,
            jwt_bearer: [enabled: true, issuers: %{"https://idp.example" => [jwks: %{"keys" => []}]}],
            resolve_jwt_bearer_subject: fn _claims -> {:error, :unused} end
          )

        assert {:error, %OAuthError{error: :unsupported_grant_type, reason: :client_grant_types_not_configured},
                [%Event{name: :token_denied}]} =
                 Token.issue(config, request(config, grant_type: grant_type))
      end
    end

    test "without a per-client list, the other supported grants still reach dispatch" do
      for callback <- [nil, fn _client -> nil end], grant_type <- ["authorization_code", "refresh_token"] do
        config = config(client_grant_types: callback)

        assert {:error, %OAuthError{error: :invalid_request}, _events} =
                 Token.issue(config, request(config, grant_type: grant_type, params: %{}))
      end
    end

    test "an explicit empty per-client catalog denies every grant" do
      config = config(client_grant_types: fn _client -> [] end)
      request = request(config, grant_type: "client_credentials")

      assert {:error, %OAuthError{error: :unsupported_grant_type}, [%Event{name: :token_denied}]} =
               Token.issue(config, request)
    end

    test "malformed per-client catalog results fail loudly instead of widening access" do
      for invalid <- [:error, {:error, :store_down}, "client_credentials", ["client_credentials", ""]] do
        config = config(client_grant_types: fn _client -> invalid end)
        request = request(config, grant_type: "client_credentials")

        assert_raise ArgumentError, ~r/:client_grant_types callback must return nil or a list/, fn ->
          Token.issue(config, request)
        end
      end
    end
  end

  # The token core's `@error_*` codes are compile-time atoms passed straight to
  # `OAuthError.new/3`. They were once strings resolved with
  # `String.to_existing_atom/1` at runtime, which raises `ArgumentError` for a
  # code whose atom does not yet exist - turning a clean RFC 6749 §5.2 body into
  # a 500. These tests pin that the resolution is now total by construction.
  describe "RFC 6749 §5.2 error-code resolution is total (no String.to_existing_atom round-trip)" do
    test "an unsupported grant_type returns a clean OAuthError, never raising" do
      config = config()
      request = request(config, grant_type: "totally-unsupported-grant", params: %{})

      # No `assert_raise ArgumentError` escape hatch: the call returns the typed
      # error directly.
      assert {:error, %OAuthError{error: :unsupported_grant_type, status: 400}, _events} =
               Token.issue(config, request)
    end

    test "every emittable error code is a compile-time atom" do
      # The wire codes the token endpoint can emit (RFC 6749 §5.2). Each must
      # already exist as an atom at compile time so no runtime resolution is
      # needed; `OAuthError.new/3` requires an atom and accepts each.
      for code <- [
            :invalid_request,
            :invalid_client,
            :invalid_grant,
            :invalid_scope,
            :unsupported_grant_type
          ] do
        assert is_atom(code)
        assert %OAuthError{error: ^code} = OAuthError.new(code, "desc", status: 400)
      end
    end

    test "the old String.to_existing_atom mechanism genuinely raises on an unknown code" do
      # A string whose atom is deliberately never created anywhere in the build.
      # The retired `error_code/1` did exactly this round-trip; it would have
      # raised here, proving the latent 500 was real rather than hypothetical.
      assert_raise ArgumentError, fn ->
        String.to_existing_atom("attesto_never_created_error_code_xyz")
      end
    end
  end

  describe "identity chaining and certificate binding" do
    test "refuses to chain a certificate-bound subject token" do
      der = self_signed_cert_der()
      domain_b = "https://as-b.example"

      config =
        config(
          mtls_enabled: true,
          cert_der: fn _conn -> der end,
          identity_chaining: [
            enabled: true,
            allowed_audiences: [domain_b],
            requested_token_types: [@token_type_jwt, "urn:ietf:params:oauth:token-type:id-jag"]
          ]
        )

      mtls_input = %{
        dpop_proof: nil,
        mtls_cert_der: der,
        http_uri: "https://issuer.example/oauth/token",
        http_method: "POST"
      }

      assert {:ok, subject, _events} =
               Token.issue(config, request(config, params: %{"scope" => "read"}, sender_constraint_input: mtls_input))

      chain =
        request(config,
          grant_type: @grant_token_exchange,
          params: %{
            "subject_token" => subject.access_token,
            "subject_token_type" => @subject_token_type_access_token,
            "requested_token_type" => "urn:ietf:params:oauth:token-type:id-jag",
            "audience" => domain_b
          },
          sender_constraint_input: mtls_input
        )

      assert {:error, %OAuthError{error: :invalid_request, reason: :certificate_bound_subject_token}, _events} =
               Token.issue(config, chain)
    end
  end
end
