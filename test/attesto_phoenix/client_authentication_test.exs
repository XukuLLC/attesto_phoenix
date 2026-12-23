defmodule AttestoPhoenix.ClientAuthenticationTest do
  @moduledoc """
  Direct unit tests for the conn-free client-authentication core
  (RFC 6749 §2.3), shared by the token (RFC 6749 §3.2) and PAR (RFC 9126)
  endpoints.

  These exercise `AttestoPhoenix.ClientAuthentication.authenticate/4` against
  data only (the `Authorization` header values and the parsed body params),
  with no conn involved. The focus is the RFC 6749 §2.3 / §2.3.1 multiplicity
  classification: a bare body `client_id` is identification, not a second
  authentication method, so the only newly-accepted case (Basic + redundant
  matching body `client_id`) still authenticates via the Basic secret, while
  every genuine two-credential combination is rejected. Each classification
  row is covered under policies that admit registered public clients and
  policies reserved for confidential clients.
  """
  use ExUnit.Case, async: false

  import ExUnit.CaptureLog

  alias AttestoPhoenix.{ClientAuthentication, Config, OAuthError}
  alias AttestoPhoenix.ClientAuthentication.{Policy, Result}
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient

  @confidential %{id: "confidential-1", secret: "s3cr3t"}
  @public %{id: "public-1", public?: true}
  @pki_mtls %{id: "pki-mtls-1"}
  @self_signed_mtls %{id: "self-signed-mtls-1"}

  # RFC 8252 §8.4. The native public client is deliberately given a secret the
  # host registry WILL verify: the point is that a correct secret is still
  # refused, because a native app cannot hold one confidentially. The native
  # confidential client is the host's (contradictory) classification, which §8.4
  # as written does not reach.
  @native_public %{id: "native-public-1", secret: "shipped-in-the-binary", public?: true, native?: true}
  @native_confidential %{id: "native-confidential-1", secret: "s3cr3t", native?: true}

  defmodule StubKeystore do
    @moduledoc false
  end

  defmodule StubRepo do
    @moduledoc false
  end

  defmodule CIMDProbeFetcher do
    @moduledoc false

    def preflight(uri, opts) do
      send(Keyword.fetch!(opts, :test_pid), {:cimd_preflight, uri})
      :ok
    end

    def fetch(uri, opts) do
      send(Keyword.fetch!(opts, :test_pid), {:cimd_fetch, uri})
      {:error, :unexpected_fetch}
    end
  end

  defmodule AttestationChallengeStore do
    def issue(_ttl) do
      challenge = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
      Process.put(__MODULE__, [challenge | Process.get(__MODULE__, [])])
      challenge
    end

    def valid?(challenge), do: challenge in Process.get(__MODULE__, [])
  end

  def capture_method_event(_event, measurements, metadata, owner) do
    send(owner, {:method_mismatch, measurements, metadata})
  end

  defp capture_method_mismatches do
    id = {__MODULE__, make_ref()}

    :ok =
      :telemetry.attach(
        id,
        [:attesto_phoenix, :client_authentication, :method_mismatch],
        &__MODULE__.capture_method_event/4,
        self()
      )

    on_exit(fn -> :telemetry.detach(id) end)
  end

  setup do
    clients =
      Map.new(
        [@confidential, @public, @native_public, @native_confidential, @pki_mtls, @self_signed_mtls],
        &{&1.id, &1}
      )

    config = %Config{
      issuer: "https://issuer.example",
      audience: "https://api.example.com",
      keystore: StubKeystore,
      repo: StubRepo,
      load_client: fn
        "revoked-1" -> {:error, :revoked}
        id -> Map.fetch(clients, id) |> normalize_lookup()
      end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn
        %{secret: secret}, given -> secret == given
        _unknown, _given -> false
      end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_id: fn client -> client.id end,
      client_public?: fn client -> Map.get(client, :public?, false) end,
      client_native?: fn client -> Map.get(client, :native?, false) end,
      client_auth_method: fn
        @pki_mtls -> "tls_client_auth"
        @self_signed_mtls -> "self_signed_tls_client_auth"
        %{public?: true} -> "none"
        _client -> "client_secret_basic"
      end,
      replay_check: fn _key, _ttl -> :ok end
    }

    {:ok, config: config}
  end

  describe "registered authentication method enforcement" do
    test "strict secret transport mismatch emits bounded diagnostics", %{config: config} do
      capture_method_mismatches()

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @confidential.id, "client_secret" => @confidential.secret}, config,
          allow_public: true
        )
      )

      assert_receive {:method_mismatch, %{count: 1}, metadata}

      assert metadata == %{
               registered_method: "client_secret_basic",
               presented_method: "client_secret_post",
               reason: :method_mismatch,
               outcome: :rejected
             }
    end

    test "CIMD method mismatch reports one bounded registered-method value", %{config: config} do
      capture_method_mismatches()

      client_id = "cimd-client"

      for {declared, registered_method} <- [
            {["private_key_jwt"], "private_key_jwt"},
            {["private_key_jwt", "tls_client_auth"], :multiple}
          ] do
        cimd = %CIMDClient{
          metadata: %{
            "client_id" => client_id,
            "token_endpoint_auth_methods_supported" => declared
          }
        }

        cimd_config = %{
          config
          | load_client: fn
              ^client_id -> {:ok, cimd}
              _other -> {:error, :not_found}
            end
        }

        assert_generic_invalid_client(authenticate([], %{"client_id" => client_id}, cimd_config, allow_public: true))

        assert_receive {:method_mismatch, %{count: 1}, metadata}

        assert metadata == %{
                 registered_method: registered_method,
                 presented_method: "none",
                 reason: :method_mismatch,
                 outcome: :rejected
               }
      end
    end

    test "observation permits both secret transport directions", %{config: config} do
      capture_method_mismatches()
      config = %{config | client_secret_auth_method_policy: :observe}

      assert {:ok, %Result{method: :client_secret_post}} =
               authenticate([], %{"client_id" => @confidential.id, "client_secret" => @confidential.secret}, config,
                 allow_public: true
               )

      assert_receive {:method_mismatch, %{count: 1}, %{outcome: :observed}}

      config = %{config | client_auth_method: fn _ -> "client_secret_post" end}

      assert {:ok, %Result{method: :client_secret_basic}} =
               authenticate(basic(@confidential.id, @confidential.secret), %{}, config, allow_public: true)

      assert_receive {:method_mismatch, %{count: 1}, %{outcome: :observed}}
    end

    test "secret observation still rejects invalid secrets and native public clients", %{config: config} do
      config = %{config | client_secret_auth_method_policy: :observe}

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @confidential.id, "client_secret" => "incorrect"}, config, allow_public: true)
      )

      config = %{config | client_auth_method: fn _ -> "client_secret_basic" end}

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @native_public.id, "client_secret" => @native_public.secret}, config,
          allow_public: true
        )
      )
    end

    test "secret observation never downgrades other registered methods", %{config: config} do
      for method <- ["private_key_jwt", "tls_client_auth", "attest_jwt_client_auth", "none"] do
        config = %{
          config
          | client_secret_auth_method_policy: :observe,
            client_auth_method: fn _ -> method end
        }

        assert_generic_invalid_client(
          authenticate(basic(@confidential.id, @confidential.secret), %{}, config, allow_public: true)
        )
      end
    end

    test "secret observation still requires trusted registration and server method support", %{config: config} do
      missing = %{config | client_secret_auth_method_policy: :observe, client_auth_method: nil}

      assert_generic_invalid_client(
        authenticate(basic(@confidential.id, @confidential.secret), %{}, missing, allow_public: true)
      )

      basic_only = %{
        config
        | client_secret_auth_method_policy: :observe,
          token_endpoint_auth_methods_supported: ["client_secret_basic"]
      }

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @confidential.id, "client_secret" => @confidential.secret}, basic_only,
          allow_public: true
        )
      )
    end

    @authentication_endpoints [
      :token,
      :par,
      :introspection,
      :device_authorization,
      :backchannel_authentication,
      :revocation
    ]

    test "a legacy private_key_jwt registration cannot use its valid old secret on any authentication route", %{
      config: config
    } do
      test_process = self()

      config = %{
        registered_method_config(config, :private_key_jwt)
        | verify_client_secret: fn client, _secret ->
            send(test_process, {:secret_checked, client})
            false
          end,
          verify_dummy_client_secret: fn secret ->
            send(test_process, {:dummy_secret_checked, secret})
            false
          end
      }

      for endpoint <- @authentication_endpoints do
        policy = Policy.for_endpoint(config, endpoint)

        assert_generic_invalid_client(
          ClientAuthentication.authenticate(basic(@confidential.id, @confidential.secret), %{}, config, policy)
        )

        assert_receive {:dummy_secret_checked, secret} when secret == @confidential.secret
        refute_received {:secret_checked, _client}

        assert_generic_invalid_client(
          ClientAuthentication.authenticate(
            [],
            %{
              "client_id" => @confidential.id,
              "client_secret" => @confidential.secret,
              "token_endpoint_auth_method" => "client_secret_post"
            },
            config,
            policy
          )
        )

        assert_receive {:dummy_secret_checked, secret} when secret == @confidential.secret
        refute_received {:secret_checked, _client}
      end
    end

    test "Basic and post reject CIMD URLs without resolving them", %{config: config} do
      test_process = self()

      cimd_options =
        Keyword.merge(config.client_id_metadata,
          enabled: true,
          fetcher: CIMDProbeFetcher,
          test_pid: test_process
        )

      config = %{
        config
        | client_id_metadata: cimd_options,
          verify_client_secret: fn client, _secret ->
            send(test_process, {:secret_checked, client})
            false
          end,
          verify_dummy_client_secret: fn secret ->
            send(test_process, {:dummy_secret_checked, secret})
            false
          end
      }

      client_id = "https://client.example/client.json"

      assert_generic_invalid_client(authenticate(basic(client_id, "secret"), %{}, config, allow_public: false))
      assert_receive {:dummy_secret_checked, _secret}
      refute_received {:secret_checked, _client}

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => client_id, "client_secret" => "secret"}, config, allow_public: false)
      )

      assert_receive {:dummy_secret_checked, _secret}
      refute_received {:secret_checked, _client}
      refute_received {:cimd_preflight, _uri}
      refute_received {:cimd_fetch, _uri}
    end

    test "unknown clients use the explicit dummy-work callback without entering a typed verifier", %{config: config} do
      test_process = self()

      config = %{
        config
        | verify_client_secret: fn %{secret: expected}, supplied -> expected == supplied end,
          verify_dummy_client_secret: fn supplied ->
            send(test_process, {:dummy_secret_checked, supplied})
            false
          end
      }

      assert_generic_invalid_client(
        authenticate(basic("missing-client", "presented-secret"), %{}, config, allow_public: false)
      )

      assert_receive {:dummy_secret_checked, "presented-secret"}
    end

    test "a failing dummy-work callback leaves the refusal unchanged and is logged", %{config: config} do
      for failure <- [fn _secret -> raise "boom" end, fn _secret -> exit(:boom) end] do
        config = %{config | verify_dummy_client_secret: failure}

        log =
          ExUnit.CaptureLog.capture_log(fn ->
            assert_generic_invalid_client(
              authenticate(basic("missing-client", "presented-secret"), %{}, config, allow_public: false)
            )
          end)

        assert log =~ "verify_dummy_client_secret callback failed"
        refute log =~ "presented-secret"
      end
    end

    test "Basic and post registrations are distinct even when both methods are supported", %{config: config} do
      for registered <- [:client_secret_basic, :client_secret_post], endpoint <- @authentication_endpoints do
        configured = registered_method_config(config, registered)
        policy = Policy.for_endpoint(configured, endpoint)

        basic_result =
          ClientAuthentication.authenticate(basic(@confidential.id, @confidential.secret), %{}, configured, policy)

        post_result =
          ClientAuthentication.authenticate(
            [],
            %{"client_id" => @confidential.id, "client_secret" => @confidential.secret},
            configured,
            policy
          )

        if registered == :client_secret_basic do
          assert {:ok, %Result{method: :client_secret_basic}} = basic_result
          assert_generic_invalid_client(post_result)
        else
          assert {:ok, %Result{method: :client_secret_post}} = post_result
          assert_generic_invalid_client(basic_result)
        end
      end
    end

    test "registered private_key_jwt still accepts a valid assertion at each supporting endpoint", %{config: config} do
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        registered_method_config(config, :private_key_jwt)
        | client_jwks: fn @confidential -> %{"keys" => [public_jwk(key)]} end,
          client_auth_signing_algs: Attesto.SigningAlg.fapi_algs(),
          client_auth_enforce_fapi_alg_policy: true
      }

      for endpoint <- @authentication_endpoints do
        assert {:ok, %Result{method: :private_key_jwt}} =
                 ClientAuthentication.authenticate(
                   [],
                   assertion_params(key, "ES256"),
                   config,
                   Policy.for_endpoint(config, endpoint)
                 )
      end
    end

    test "a private_key_jwt consumed at PAR is replayed at every other authentication endpoint", %{config: config} do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {:ok, replay_state} = Agent.start_link(fn -> MapSet.new() end)

      config = %{
        registered_method_config(config, :private_key_jwt)
        | client_jwks: fn @confidential -> %{"keys" => [public_jwk(key)]} end,
          client_auth_signing_algs: Attesto.SigningAlg.fapi_algs(),
          client_auth_enforce_fapi_alg_policy: true,
          replay_check: fn replay_key, _ttl ->
            Agent.get_and_update(replay_state, fn seen ->
              if MapSet.member?(seen, replay_key),
                do: {{:error, :replay}, seen},
                else: {:ok, MapSet.put(seen, replay_key)}
            end)
          end
      }

      params = assertion_params(key, "ES256")

      assert {:ok, %Result{method: :private_key_jwt}} =
               ClientAuthentication.authenticate([], params, config, Policy.for_endpoint(config, :par))

      for endpoint <- @authentication_endpoints -- [:par] do
        assert_generic_invalid_client(
          ClientAuthentication.authenticate([], params, config, Policy.for_endpoint(config, endpoint))
        )
      end
    end

    test "a mismatched JWT method is rejected before key lookup or replay consumption", %{config: config} do
      test_process = self()
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        config
        | client_jwks: fn _client ->
            send(test_process, :keys_loaded)
            %{"keys" => [public_jwk(key)]}
          end,
          replay_check: fn _key, _ttl ->
            send(test_process, :replay_consumed)
            :ok
          end
      }

      assert_generic_invalid_client(authenticate([], assertion_params(key, "ES256"), config, allow_public: false))
      refute_received :keys_loaded
      refute_received :replay_consumed
    end

    test "valid attestation credentials cannot replace a registered private_key_jwt method", %{config: config} do
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      instance = JOSE.JWK.generate_key({:ec, "P-256"})
      config = config |> registered_method_config(:private_key_jwt) |> trust_wallet_provider(provider)

      assert_generic_invalid_client(
        authenticate(wallet_attestation_headers(provider, instance, @confidential.id), %{}, config, allow_public: false)
      )
    end

    test "certificate authentication cannot replace another registered method", %{config: config} do
      test_process = self()

      config = %{
        config
        | token_endpoint_auth_methods_supported: ["self_signed_tls_client_auth", "client_secret_basic"],
          client_mtls_metadata: fn _client -> %{"token_endpoint_auth_method" => "self_signed_tls_client_auth"} end,
          client_jwks: fn _client ->
            send(test_process, :certificate_keys_loaded)
            %{"keys" => []}
          end
      }

      assert_generic_invalid_client(
        authenticate(mtls_headers(mtls_certificate_der()), %{"client_id" => @confidential.id}, config,
          allow_public: false
        )
      )

      refute_received :certificate_keys_loaded
    end

    test "a public classification cannot omit authentication required by the registration", %{config: config} do
      config = %{config | client_auth_method: fn _client -> "private_key_jwt" end}
      assert_generic_invalid_client(authenticate([], %{"client_id" => @public.id}, config, allow_public: true))

      assert_generic_invalid_client(
        authenticate(mtls_headers(mtls_certificate_der()), %{"client_id" => @public.id}, config, allow_public: true)
      )
    end

    test "unknown or malformed trusted method lookup fails closed, including a single-method host", %{config: config} do
      for invalid <- [
            nil,
            {:error, :unavailable},
            "unknown",
            [:client_secret_basic],
            {:ok, {:ok, "client_secret_basic"}}
          ] do
        configured = %{
          config
          | token_endpoint_auth_methods_supported: ["client_secret_basic"],
            client_auth_method: fn _client -> invalid end
        }

        assert_generic_invalid_client(
          authenticate(basic(@confidential.id, @confidential.secret), %{}, configured, allow_public: true)
        )
      end
    end

    test "an absent lookup denies confidential clients even with one supported method but admits explicit public clients",
         %{config: config} do
      legacy_key_client = Map.put(@confidential, :token_endpoint_auth_method, "private_key_jwt")
      original_lookup = config.load_client

      config = %{
        config
        | client_auth_method: nil,
          load_client: fn
            "confidential-1" -> {:ok, legacy_key_client}
            id -> original_lookup.(id)
          end,
          token_endpoint_auth_methods_supported: ["client_secret_basic", "none"]
      }

      assert_generic_invalid_client(
        authenticate(basic(@confidential.id, @confidential.secret), %{}, config, allow_public: true)
      )

      assert {:ok, %Result{method: :none}} = authenticate([], %{"client_id" => @public.id}, config, allow_public: true)

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @confidential.id, "client_secret" => @confidential.secret}, config,
          allow_public: true
        )
      )

      mixed = %{config | token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"]}

      assert_generic_invalid_client(
        authenticate(basic(@confidential.id, @confidential.secret), %{}, mixed, allow_public: true)
      )

      assert_generic_invalid_client(
        authenticate([], %{"client_id" => @confidential.id, "client_secret" => @confidential.secret}, mixed,
          allow_public: true
        )
      )

      assert {:ok, %Result{method: :none}} = authenticate([], %{"client_id" => @public.id}, mixed, allow_public: true)
    end
  end

  describe "RFC 8705 mutual-TLS client authentication" do
    test "authenticates tls_client_auth only with a validated chain and matching registered identity", %{
      config: config
    } do
      der = mtls_certificate_der()

      config =
        %{
          config
          | token_endpoint_auth_methods_supported: ["tls_client_auth"],
            client_mtls_metadata: fn @pki_mtls ->
              %{
                "token_endpoint_auth_method" => "tls_client_auth",
                "tls_client_auth_san_dns" => "client.example.com"
              }
            end
        }

      assert {:ok, %Result{client: @pki_mtls, method: :tls_client_auth}} =
               authenticate(
                 mtls_headers(der, chain_validated: true),
                 %{"client_id" => @pki_mtls.id},
                 config,
                 allow_public: false
               )

      assert {:ok, %Result{client: @pki_mtls, method: :tls_client_auth}} =
               ClientAuthentication.authenticate(
                 mtls_headers(der, chain_validated: true),
                 %{"client_id" => @pki_mtls.id},
                 config,
                 Policy.for_endpoint(config, :revocation)
               )

      assert_generic_invalid_client(
        authenticate(
          mtls_headers(der, chain_validated: false),
          %{"client_id" => @pki_mtls.id},
          config,
          allow_public: false
        )
      )
    end

    test "authenticates self_signed_tls_client_auth against the registered x5c leaf", %{config: config} do
      der = mtls_certificate_der()
      other_der = mtls_certificate_der("other.example.com")

      config =
        %{
          config
          | token_endpoint_auth_methods_supported: ["self_signed_tls_client_auth"],
            client_mtls_metadata: fn @self_signed_mtls ->
              %{"token_endpoint_auth_method" => "self_signed_tls_client_auth"}
            end,
            client_jwks: fn @self_signed_mtls ->
              %{"keys" => [%{"kty" => "EC", "x5c" => [Base.encode64(der)]}]}
            end
        }

      assert {:ok, %Result{client: @self_signed_mtls, method: :self_signed_tls_client_auth}} =
               authenticate(
                 mtls_headers(der, chain_validated: false),
                 %{"client_id" => @self_signed_mtls.id},
                 config,
                 allow_public: false
               )

      assert {:ok, %Result{client: @self_signed_mtls, method: :self_signed_tls_client_auth}} =
               ClientAuthentication.authenticate(
                 mtls_headers(der, chain_validated: false),
                 %{"client_id" => @self_signed_mtls.id},
                 config,
                 Policy.for_endpoint(config, :revocation)
               )

      assert_generic_invalid_client(
        authenticate(
          mtls_headers(other_der, chain_validated: false),
          %{"client_id" => @self_signed_mtls.id},
          config,
          allow_public: false
        )
      )
    end

    test "treats a certificate as sender constraint when another client credential authenticates", %{config: config} do
      der = mtls_certificate_der()
      post_config = %{config | client_auth_method: fn _client -> "client_secret_post" end}

      assert {:ok, %Result{method: :client_secret_post}} =
               authenticate(
                 mtls_headers(der),
                 %{"client_id" => @confidential.id, "client_secret" => @confidential.secret},
                 post_config,
                 allow_public: true
               )

      assert {:ok, %Result{method: :client_secret_basic}} =
               authenticate(
                 Map.put(mtls_headers(der), :authorization, basic(@confidential.id, @confidential.secret)),
                 %{"client_id" => @confidential.id},
                 config,
                 allow_public: true
               )
    end

    test "allows a public client to use a certificate only as proof of possession", %{config: config} do
      assert {:ok, %Result{client: @public, method: :none}} =
               authenticate(
                 mtls_headers(mtls_certificate_der()),
                 %{"client_id" => @public.id},
                 config,
                 allow_public: true
               )
    end

    test "treats only nil mTLS metadata as an unregistered public client", %{config: config} do
      config = %{config | client_mtls_metadata: fn @public -> nil end}

      assert {:ok, %Result{client: @public, method: :none}} =
               authenticate(
                 mtls_headers(mtls_certificate_der()),
                 %{"client_id" => @public.id},
                 config,
                 allow_public: true
               )
    end

    test "fails closed when the mTLS metadata store fails or returns malformed output", %{config: config} do
      client = Map.put(@pki_mtls, :public?, true)

      config = %{
        config
        | load_client: fn "pki-mtls-1" -> {:ok, client} end,
          client_mtls_metadata: fn ^client -> {:error, :db_timeout} end
      }

      log =
        capture_log(fn ->
          assert_generic_invalid_client(
            authenticate(
              mtls_headers(mtls_certificate_der()),
              %{"client_id" => @pki_mtls.id},
              config,
              allow_public: true
            )
          )
        end)

      assert log =~
               "AttestoPhoenix client mTLS metadata callback reported an error; client authentication denied"

      refute log =~ "db_timeout"

      config = %{config | client_mtls_metadata: fn ^client -> :malformed end}

      malformed_log =
        capture_log(fn ->
          assert_generic_invalid_client(
            authenticate(
              mtls_headers(mtls_certificate_der()),
              %{"client_id" => @pki_mtls.id},
              config,
              allow_public: true
            )
          )
        end)

      assert malformed_log =~
               "AttestoPhoenix client mTLS metadata callback reported an error; client authentication denied"

      refute malformed_log =~ "malformed"
    end

    test "a certificate cannot make a public client eligible when the endpoint forbids public clients", %{
      config: config
    } do
      for endpoint <- [:introspection, :backchannel_authentication] do
        assert_generic_invalid_client(
          ClientAuthentication.authenticate(
            mtls_headers(mtls_certificate_der()),
            %{"client_id" => @public.id},
            config,
            Policy.for_endpoint(config, endpoint)
          )
        )
      end
    end

    test "introspection and backchannel authentication reject self-asserted CIMD clients", %{config: config} do
      for endpoint <- [:introspection, :backchannel_authentication] do
        policy = Policy.for_endpoint(config, endpoint)
        refute policy.allow_cimd_clients
      end

      assert Policy.for_endpoint(config, :token).allow_cimd_clients
      assert Policy.for_endpoint(config, :par).allow_cimd_clients
    end

    test "a CIMD client rejected by endpoint policy is not fetched", %{config: config} do
      owner = self()

      config = %{
        config
        | client_id_metadata: [
            enabled: true,
            fetcher: CIMDProbeFetcher,
            test_pid: owner
          ]
      }

      client_id = "https://client.example/client.json"

      assert {:error, %OAuthError{error: :invalid_client}} =
               ClientAuthentication.authenticate(
                 [],
                 %{"client_id" => client_id},
                 config,
                 Policy.for_endpoint(config, :introspection)
               )

      refute_received {:cimd_preflight, _uri}
      refute_received {:cimd_fetch, _uri}
    end
  end

  describe "classification: Basic header, no body credential (allow_public: true)" do
    test "Basic + no body params -> client_secret_basic", %{config: config} do
      assert {:ok, %Result{client: @confidential, client_id: "confidential-1", method: method}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true)

      assert method == :client_secret_basic
    end

    test "Basic + matching body client_id -> client_secret_basic (redundant id allowed)", %{
      config: config
    } do
      params = %{"client_id" => "confidential-1"}

      assert {:ok, %Result{client: @confidential, method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: true)
    end

    test "Basic + conflicting body client_id -> invalid_request", %{config: config} do
      params = %{"client_id" => "someone-else"}

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: true)
    end

    test "Basic + body client_secret -> invalid_request (two credentials)", %{config: config} do
      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: true)
    end

    test "Basic + client_assertion -> invalid_request (two credentials)", %{config: config} do
      params = %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => "header.body.sig"
      }

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: true)
    end
  end

  describe "classification: Basic header, no body credential (allow_public: false)" do
    test "Basic + no body params -> client_secret_basic", %{config: config} do
      assert {:ok, %Result{client: @confidential, method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: false)
    end

    test "Basic + matching body client_id -> client_secret_basic (redundant id allowed)", %{
      config: config
    } do
      params = %{"client_id" => "confidential-1"}

      assert {:ok, %Result{client: @confidential, method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: false)
    end

    test "Basic + conflicting body client_id -> invalid_request", %{config: config} do
      params = %{"client_id" => "someone-else"}

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: false)
    end

    test "Basic + body client_secret -> invalid_request (two credentials)", %{config: config} do
      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: false)
    end

    test "Basic + client_assertion -> invalid_request (two credentials)", %{config: config} do
      params = %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => "header.body.sig"
      }

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate(basic("confidential-1", "s3cr3t"), params, config, allow_public: false)
    end
  end

  describe "classification: body client_secret + client_assertion (two credentials)" do
    test "rejected with invalid_request under allow_public: true", %{config: config} do
      params = %{
        "client_id" => "confidential-1",
        "client_secret" => "s3cr3t",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => "header.body.sig"
      }

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate([], params, config, allow_public: true)
    end

    test "rejected with invalid_request under allow_public: false", %{config: config} do
      params = %{
        "client_id" => "confidential-1",
        "client_secret" => "s3cr3t",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => "header.body.sig"
      }

      assert {:error, %OAuthError{error: :invalid_request}} =
               authenticate([], params, config, allow_public: false)
    end
  end

  describe "body credentials: client_secret_post and the public path" do
    setup %{config: config} do
      {:ok, config: registered_method_config(config, :client_secret_post)}
    end

    test "body client_id + client_secret -> client_secret_post (allow_public: true)", %{
      config: config
    } do
      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert {:ok, %Result{client: @confidential, method: :client_secret_post}} =
               authenticate([], params, config, allow_public: true)
    end

    test "body client_id + client_secret -> client_secret_post (allow_public: false)", %{
      config: config
    } do
      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert {:ok, %Result{client: @confidential, method: :client_secret_post}} =
               authenticate([], params, config, allow_public: false)
    end

    test "body client_id, no secret -> public client when allow_public: true", %{config: config} do
      params = %{"client_id" => "public-1"}

      assert {:ok, %Result{client: @public, client_id: "public-1", method: :none}} =
               authenticate([], params, config, allow_public: true)
    end

    test "body client_id, no secret -> invalid_client when allow_public: false", %{config: config} do
      # RFC 6749 §2.3.1: with the public path closed, a body client_id without
      # a secret is a confidential client that failed to authenticate.
      params = %{"client_id" => "confidential-1"}

      assert {:error, %OAuthError{error: :invalid_client, error_description: description}} =
               authenticate([], params, config, allow_public: false)

      assert description == "client authentication required"
    end

    test "a non-public client on the secretless path fails closed even when allow_public: true",
         %{config: config} do
      # A client the host does not mark public cannot ride the secretless path.
      params = %{"client_id" => "confidential-1"}

      assert {:error, %OAuthError{error: :invalid_client}} =
               authenticate([], params, config, allow_public: true)
    end

    test "no credentials at all -> invalid_client", %{config: config} do
      assert {:error, %OAuthError{error: :invalid_client}} =
               authenticate([], %{}, config, allow_public: true)
    end
  end

  describe "confidential verification (generic failure, no existence oracle)" do
    test "wrong secret -> generic invalid_client", %{config: config} do
      params = %{"client_id" => "confidential-1", "client_secret" => "nope"}

      assert {:error,
              %OAuthError{
                error: :invalid_client,
                error_description: "client authentication failed"
              }} =
               authenticate([], params, config, allow_public: true)
    end

    test "unknown client -> same generic invalid_client message", %{config: config} do
      params = %{"client_id" => "does-not-exist", "client_secret" => "whatever"}

      assert {:error,
              %OAuthError{
                error: :invalid_client,
                error_description: "client authentication failed"
              }} =
               authenticate([], params, config, allow_public: true)
    end

    test "revoked client -> same generic invalid_client message", %{config: config} do
      params = %{"client_id" => "revoked-1", "client_secret" => "anything"}

      assert {:error,
              %OAuthError{
                error: :invalid_client,
                error_description: "client authentication failed"
              }} =
               authenticate([], params, config, allow_public: true)
    end

    test "an unexpected client-store result is a sanitized integration failure", %{config: config} do
      config = %{config | load_client: fn _id -> {:error, :store_unavailable} end}
      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert_raise RuntimeError, ":load_client callback violated its return contract", fn ->
        authenticate([], params, config, allow_public: true)
      end

      assert_raise RuntimeError, ":load_client callback violated its return contract", fn ->
        ClientAuthentication.resolve_client(config, "public-1")
      end
    end

    test "Basic credentials reject a conflicting host client_id", %{config: config} do
      config = %{config | client_id: fn _client -> "different-client" end}

      assert_generic_invalid_client(authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true))
    end

    test "body credentials reject a conflicting host client_id", %{config: config} do
      config = %{
        registered_method_config(config, :client_secret_post)
        | client_id: fn _client -> "different-client" end
      }

      params = %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"}

      assert_generic_invalid_client(authenticate([], params, config, allow_public: true))
    end

    test "Basic credentials never produce a successful result with an empty client_id", %{
      config: config
    } do
      config = %{
        config
        | load_client: fn "" -> {:ok, @confidential} end,
          client_id: nil
      }

      assert_generic_invalid_client(authenticate(basic("", "s3cr3t"), %{}, config, allow_public: true))
    end

    test "an empty Basic password is rejected without consulting the client store", %{config: config} do
      owner = self()

      config = %{
        config
        | load_client: fn client_id ->
            send(owner, {:client_loaded, client_id})
            {:ok, @confidential}
          end,
          verify_dummy_client_secret: fn secret ->
            send(owner, {:dummy_checked, secret})
            false
          end
      }

      assert_generic_invalid_client(authenticate(basic("confidential-1", ""), %{}, config, allow_public: true))
      assert_received {:dummy_checked, ""}
      refute_received {:client_loaded, _client_id}
    end

    test "public credentials reject a conflicting host client_id", %{config: config} do
      config = %{config | client_id: fn _client -> "different-client" end}

      assert_generic_invalid_client(authenticate([], %{"client_id" => "public-1"}, config, allow_public: true))
    end

    test "an absent host client_id callback preserves the credential-carried identifier", %{
      config: config
    } do
      config = %{config | client_id: nil}

      assert {:ok,
              %Result{
                client: @confidential,
                client_id: "confidential-1",
                method: :client_secret_basic
              }} = authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true)
    end

    test "a configured client_id callback cannot fall through on an invalid result", %{config: config} do
      for invalid <- [nil, "", 123, {:error, :store_unavailable}] do
        configured = %{config | client_id: fn _client -> invalid end}

        error =
          assert_raise RuntimeError, fn ->
            authenticate(basic("confidential-1", "s3cr3t"), %{}, configured, allow_public: true)
          end

        assert Exception.message(error) ==
                 "AttestoPhoenix.Config :client_id callback violated its return contract"

        refute Exception.message(error) =~ "store_unavailable"
      end
    end
  end

  describe "configured authentication-method catalog" do
    test "an explicit empty catalog refuses a valid client credential", %{config: config} do
      config = %{config | token_endpoint_auth_methods_supported: []}

      assert_generic_invalid_client(authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true))
    end

    test "only nil leaves the catalog unrestricted", %{config: config} do
      config = %{config | token_endpoint_auth_methods_supported: nil}

      assert {:ok, %Result{method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true)
    end
  end

  describe "private_key_jwt identity agreement" do
    setup %{config: config} do
      {:ok, config: registered_method_config(config, :private_key_jwt)}
    end

    test "rejects a conflicting host client_id after verification without consuming jti", %{
      config: config
    } do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}
      test_process = self()

      config = %{
        config
        | client_id: fn _client -> "different-client" end,
          client_jwks: fn @confidential -> client_jwks end,
          replay_check: fn _key, _ttl -> send(test_process, :jti_consumed) end
      }

      params = %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1")
      }

      assert_generic_invalid_client(authenticate([], params, config, allow_public: true))
      refute_received :jti_consumed
    end

    test "unexpected replay callback results fail loudly instead of impersonating assertion replay", %{
      config: config
    } do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}
      params = assertion_params(client_key, "ES256")

      for invalid <- [nil, :unexpected, {:error, :storage_unavailable}] do
        configured = %{
          config
          | client_jwks: fn @confidential -> client_jwks end,
            replay_check: fn _key, _ttl -> invalid end
        }

        assert_raise ArgumentError,
                     ~r/:replay_check must return :ok or \{:error, :replay\}/,
                     fn -> authenticate([], params, configured, allow_public: false) end
      end
    end

    test "only the exact replay result is classified as assertion replay", %{config: config} do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})
      client_jwks = %{"keys" => [public_jwk(client_key)]}
      test_process = self()

      configured = %{
        config
        | client_jwks: fn @confidential -> client_jwks end,
          replay_check: fn _key, _ttl ->
            send(test_process, :assertion_replay_checked)
            {:error, :replay}
          end
      }

      assert_generic_invalid_client(
        authenticate([], assertion_params(client_key, "ES256"), configured, allow_public: false)
      )

      assert_received :assertion_replay_checked
    end
  end

  describe "private_key_jwt key-bound algorithm policy" do
    setup %{config: config} do
      {:ok, config: registered_method_config(config, :private_key_jwt)}
    end

    test "FAPI and explicit non-FAPI policies reject weak PS256", %{config: config} do
      key = JOSE.JWK.generate_key({:rsa, 1024})
      trusted = public_jwk(key, %{"alg" => "PS256"})
      config = %{config | client_jwks: fn @confidential -> %{"keys" => [trusted]} end}
      params = assertion_params(key, "PS256")

      assert_generic_invalid_client(
        authenticate([], params, config,
          allow_public: false,
          assertion_signing_algs: ["PS256"],
          assertion_enforce_fapi_alg_policy: true
        )
      )

      assert_generic_invalid_client(
        authenticate([], params, config,
          allow_public: false,
          assertion_signing_algs: ["PS256"],
          assertion_enforce_fapi_alg_policy: false
        )
      )
    end

    test "the default policy accepts legacy and exact Ed25519 identifiers", %{config: config} do
      key = JOSE.JWK.generate_key({:okp, :Ed25519})

      for alg <- ["EdDSA", "Ed25519"] do
        trusted = public_jwk(key, %{"alg" => alg})
        configured = %{config | client_jwks: fn @confidential -> %{"keys" => [trusted]} end}

        assert {:ok, %Result{method: :private_key_jwt}} =
                 authenticate([], assertion_params(key, alg), configured,
                   allow_public: false,
                   assertion_signing_algs: Attesto.SigningAlg.fapi_algs(),
                   assertion_enforce_fapi_alg_policy: true
                 )
      end
    end

    test "legacy EdDSA over Ed448 requires an explicit non-FAPI policy", %{config: config} do
      enable_ed448_support()
      key = JOSE.JWK.generate_key({:okp, :Ed448})
      trusted = public_jwk(key, %{"alg" => "EdDSA"})
      config = %{config | client_jwks: fn @confidential -> %{"keys" => [trusted]} end}
      params = assertion_params(key, "EdDSA")

      assert_generic_invalid_client(
        authenticate([], params, config,
          allow_public: false,
          assertion_signing_algs: ["EdDSA"],
          assertion_enforce_fapi_alg_policy: true
        )
      )

      assert {:ok, %Result{method: :private_key_jwt}} =
               authenticate([], params, config,
                 allow_public: false,
                 assertion_signing_algs: ["EdDSA"],
                 assertion_enforce_fapi_alg_policy: false
               )
    end
  end

  describe "native apps: client authentication must be none (RFC 8252 §8.4)" do
    test "a native public client presenting client_secret_basic is rejected", %{config: config} do
      config = %{config | client_auth_method: fn _client -> "client_secret_basic" end}

      # The secret is correct - `verify_client_secret` returns true for it - and
      # the authentication is still refused, with the generic message that
      # reveals nothing about the client's registration.
      assert_generic_invalid_client(
        authenticate(basic("native-public-1", "shipped-in-the-binary"), %{}, config, allow_public: true)
      )
    end

    test "a native public client presenting client_secret_post is rejected", %{config: config} do
      config = %{config | client_auth_method: fn _client -> "client_secret_post" end}
      params = %{"client_id" => "native-public-1", "client_secret" => "shipped-in-the-binary"}

      assert_generic_invalid_client(authenticate([], params, config, allow_public: true))
    end

    test "a native public client authenticating with none succeeds", %{config: config} do
      assert {:ok, %Result{client: @native_public, client_id: "native-public-1", method: :none}} =
               authenticate([], %{"client_id" => "native-public-1"}, config, allow_public: true)
    end

    test "a native public client uses none at PAR and cannot substitute a shipped secret", %{config: config} do
      config = %{
        config
        | client_auth_method: fn
            %{id: "native-public-1"} -> "none"
            _client -> "client_secret_basic"
          end
      }

      policy = Policy.for_endpoint(config, :par)

      assert policy.allow_public

      assert {:ok, %Result{client_id: "native-public-1", method: :none}} =
               ClientAuthentication.authenticate([], %{"client_id" => "native-public-1"}, config, policy)

      assert_generic_invalid_client(
        ClientAuthentication.authenticate(
          basic("native-public-1", "shipped-in-the-binary"),
          %{},
          config,
          policy
        )
      )

      # The same PAR policy still accepts an ordinary confidential client's
      # registered secret.
      assert {:ok, %Result{method: :client_secret_basic}} =
               ClientAuthentication.authenticate(basic("confidential-1", "s3cr3t"), %{}, config, policy)
    end

    # RFC 8252 §8.4 carves out per-instance credentials provisioned by dynamic
    # registration; those are genuinely confidential. The host claims that case
    # by explicitly classifying the native client as confidential.
    test "a native client the host EXPLICITLY marks confidential still authenticates by secret", %{config: config} do
      assert {:ok, %Result{client: @native_confidential, method: :client_secret_basic}} =
               authenticate(basic("native-confidential-1", "s3cr3t"), %{}, config, allow_public: true)
    end

    # The footgun: a host that wires :client_native? but not :client_public?.
    # `client_public?/2`'s own fail-closed default is `false` (confidential),
    # which here would mean "accept the shipped secret" - the exact thing §8.4
    # forbids. For the native check the default must flip to public.
    test "a native client is refused a secret when :client_public? is not configured", %{config: config} do
      config = %{config | client_public?: nil}

      assert_generic_invalid_client(
        authenticate(basic("native-confidential-1", "s3cr3t"), %{}, config, allow_public: true)
      )

      assert_generic_invalid_client(
        authenticate(basic("native-public-1", "shipped-in-the-binary"), %{}, config, allow_public: true)
      )

      # A non-native client is unaffected by that default.
      assert {:ok, %Result{method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true)
    end

    # The refusal above must not leave the client unable to authenticate AT ALL.
    # `none` is the method RFC 8252 §8.1/§8.4 prescribe for a native app, so the
    # same "unclassified native client is public" rule has to admit it here -
    # otherwise marking a client native without also wiring `:client_public?`
    # would brick it on every path.
    test "a native client with no :client_public? callback still authenticates with none", %{config: config} do
      config = %{config | client_public?: nil}

      assert {:ok, %Result{client_id: "native-public-1", method: :none}} =
               authenticate([], %{"client_id" => "native-public-1"}, config, allow_public: true)

      # The default flips only for native clients: an unclassified NON-native
      # client is still confidential, so the secretless path stays closed to it.
      assert_generic_invalid_client(authenticate([], %{"client_id" => "confidential-1"}, config, allow_public: true))
    end

    test "a native public client presenting private_key_jwt is rejected", %{config: config} do
      # A private key shipped inside an installed app is no more confidential
      # than a shared secret, so the assertion path is closed too: the client
      # authenticates with `none` and relies on PKCE (§8.1).
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        config
        | client_auth_method: fn _client -> "private_key_jwt" end,
          client_jwks: fn @native_public -> %{"keys" => [public_jwk(client_key)]} end
      }

      params = %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "native-public-1")
      }

      assert_generic_invalid_client(authenticate([], params, config, allow_public: true))
    end

    test "an ordinary public client is unaffected", %{config: config} do
      assert {:ok, %Result{client: @public, method: :none}} =
               authenticate([], %{"client_id" => "public-1"}, config, allow_public: true)
    end

    test "an ordinary confidential client is unaffected", %{config: config} do
      assert {:ok, %Result{client: @confidential, method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: true)
    end

    test "a host that exposes no :client_native? callback sees no change", %{config: config} do
      config = %{config | client_native?: nil, client_auth_method: fn _client -> "client_secret_basic" end}

      assert {:ok, %Result{client: @native_public, method: :client_secret_basic}} =
               authenticate(basic("native-public-1", "shipped-in-the-binary"), %{}, config, allow_public: true)
    end
  end

  describe "current endpoint client-authentication policy matrix" do
    @endpoint_matrix [
      {:token, true},
      {:par, true},
      {:introspection, false},
      {:device_authorization, true},
      {:backchannel_authentication, false},
      {:revocation, true}
    ]

    @all_methods [
      :client_secret_basic,
      :client_secret_post,
      :private_key_jwt,
      :attest_jwt_client_auth,
      :none
    ]

    test "pins the accepted and rejected methods for every policy endpoint", %{config: config} do
      config = %{
        config
        | client_auth_signing_algs: Attesto.SigningAlg.fapi_algs(),
          client_auth_enforce_fapi_alg_policy: true
      }

      for {endpoint, allow_public} <- @endpoint_matrix do
        policy = Policy.for_endpoint(config, endpoint)
        expected_methods = if allow_public, do: @all_methods, else: @all_methods -- [:none]

        assert policy.allow_public == allow_public
        assert policy.assertion_max_lifetime == 300
        assert policy.assertion_signing_algs == config.client_auth_signing_algs
        assert policy.assertion_enforce_fapi_alg_policy == config.client_auth_enforce_fapi_alg_policy

        expected_audiences =
          case endpoint do
            endpoint when endpoint in [:token, :backchannel_authentication] ->
              Config.client_assertion_audiences(config)

            _other ->
              [config.issuer]
          end

        assert policy.assertion_audiences == expected_audiences

        for method <- @all_methods do
          result = authenticate_endpoint_method(method, policy, config)

          if method in expected_methods do
            assert {:ok, %Result{method: ^method}} = result
          else
            assert {:error,
                    %OAuthError{
                      error: :invalid_client,
                      error_description: "client authentication required"
                    }} = result
          end
        end
      end
    end

    defp authenticate_endpoint_method(:client_secret_basic, policy, config) do
      config = %{config | token_endpoint_auth_methods_supported: ["client_secret_basic"]}
      ClientAuthentication.authenticate(basic("confidential-1", "s3cr3t"), %{}, config, policy)
    end

    defp authenticate_endpoint_method(:client_secret_post, policy, config) do
      config = %{
        registered_method_config(config, :client_secret_post)
        | token_endpoint_auth_methods_supported: ["client_secret_post"]
      }

      ClientAuthentication.authenticate(
        [],
        %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"},
        config,
        policy
      )
    end

    defp authenticate_endpoint_method(:private_key_jwt, policy, config) do
      client_key = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        registered_method_config(config, :private_key_jwt)
        | token_endpoint_auth_methods_supported: ["private_key_jwt"],
          client_jwks: fn @confidential -> %{"keys" => [public_jwk(client_key)]} end
      }

      ClientAuthentication.authenticate([], assertion_params(client_key, "ES256"), config, policy)
    end

    defp authenticate_endpoint_method(:attest_jwt_client_auth, policy, config) do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        registered_method_config(config, :attest_jwt_client_auth)
        | token_endpoint_auth_methods_supported: ["attest_jwt_client_auth"],
          trusted_wallet_provider_jwks: %{"keys" => [public_jwk(wallet_provider_key)]}
      }

      ClientAuthentication.authenticate(
        wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1"),
        %{},
        config,
        policy
      )
    end

    defp authenticate_endpoint_method(:none, policy, config) do
      config = %{config | token_endpoint_auth_methods_supported: ["none"]}

      ClientAuthentication.authenticate(
        [],
        %{"client_id" => "public-1"},
        config,
        policy
      )
    end
  end

  describe "attest_jwt_client_auth" do
    setup %{config: config} do
      {:ok, config: %{config | client_auth_method: fn _client -> "attest_jwt_client_auth" end}}
    end

    test "missing or rejected Challenges return a fresh Challenge and valid retry authenticates", %{config: config} do
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      instance = JOSE.JWK.generate_key({:ec, "P-256"})
      owner = self()

      config = %{
        trust_wallet_provider(config, provider)
        | wallet_attestation_challenge_store: AttestationChallengeStore,
          replay_check: fn _key, _ttl ->
            send(owner, :proof_consumed)
            :ok
          end
      }

      challenges =
        for pop_overrides <- [%{}, %{"challenge" => "not-issued"}] do
          headers = wallet_attestation_headers(provider, instance, "confidential-1", %{}, nil, pop_overrides)

          assert {:error, %OAuthError{error: :use_attestation_challenge, status: 400} = error} =
                   authenticate(headers, %{}, config, allow_public: false)

          assert [{"oauth-client-attestation-challenge", challenge}] = error.headers
          assert AttestationChallengeStore.valid?(challenge)
          refute_received :proof_consumed

          conn = OAuthError.render(Plug.Test.conn(:post, "/token"), error, config: config)
          assert conn.status == 400
          assert Plug.Conn.get_resp_header(conn, "oauth-client-attestation-challenge") == [challenge]
          assert Plug.Conn.get_resp_header(conn, "cache-control") == ["no-store"]
          assert JSON.decode!(conn.resp_body)["error"] == "use_attestation_challenge"

          headers =
            wallet_attestation_headers(provider, instance, "confidential-1", %{}, nil, %{"challenge" => challenge})

          assert {:ok, %Result{method: :attest_jwt_client_auth, attestation_jkt: jkt}} =
                   authenticate(headers, %{}, config, allow_public: false)

          assert jkt == JOSE.JWK.thumbprint(instance)

          assert_received :proof_consumed
          challenge
        end

      assert length(Enum.uniq(challenges)) == 2
    end

    test "an unauthenticated proof cannot elicit a Challenge", %{config: config} do
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      instance = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        trust_wallet_provider(config, provider)
        | wallet_attestation_challenge_store: AttestationChallengeStore
      }

      headers =
        wallet_attestation_headers(provider, instance, "confidential-1", %{}, JOSE.JWK.generate_key({:ec, "P-256"}))

      assert {:error, %OAuthError{error: :invalid_client, headers: []}} =
               authenticate(headers, %{}, config, allow_public: false)
    end

    test "combined DPoP authentication stays unadvertised and missing separate PoP is rejected", %{config: config} do
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      instance = JOSE.JWK.generate_key({:ec, "P-256"})

      config = %{
        trust_wallet_provider(config, provider)
        | token_endpoint_auth_methods_supported: ["attest_jwt_client_auth", "attest_jwt_client_auth_dpop"]
      }

      assert Config.token_endpoint_auth_methods_supported(config) == ["attest_jwt_client_auth"]

      headers =
        wallet_attestation_headers(provider, instance, "confidential-1")
        |> Map.put(:oauth_client_attestation_pop, [])
        |> Map.put(:dpop, ["present-but-unsupported-combined-proof"])

      assert {:error, %OAuthError{error: :invalid_client}} =
               authenticate(headers, %{}, config, allow_public: false)
    end

    test "authenticates as the verified attestation sub", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      config = trust_wallet_provider(config, wallet_provider_key)

      assert {:ok,
              %Result{
                client: @confidential,
                client_id: "confidential-1",
                method: :attest_jwt_client_auth
              }} =
               authenticate(
                 wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1"),
                 %{},
                 config,
                 allow_public: false
               )
    end

    test "allows a native public wallet because the attestation proves an instance key", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      config = trust_wallet_provider(config, wallet_provider_key)

      assert {:ok, %Result{client: @native_public, method: :attest_jwt_client_auth}} =
               authenticate(
                 wallet_attestation_headers(wallet_provider_key, instance_key, "native-public-1"),
                 %{},
                 config,
                 allow_public: false
               )
    end

    test "rejects wrong-key or malformed attestations and an invalid PoP", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      wrong_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      wrong_instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      config = trust_wallet_provider(config, wallet_provider_key)

      invalid_headers = [
        wallet_attestation_headers(wrong_provider_key, instance_key, "confidential-1"),
        wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1", %{"exp" => nil}),
        wallet_attestation_headers(
          wallet_provider_key,
          instance_key,
          "confidential-1",
          %{},
          wrong_instance_key
        )
      ]

      for headers <- invalid_headers do
        headers
        |> authenticate(%{}, config, allow_public: false)
        |> assert_generic_invalid_client()
      end
    end

    test "an expired signed attestation requests a fresh attestation", %{config: config} do
      provider = JOSE.JWK.generate_key({:ec, "P-256"})
      instance = JOSE.JWK.generate_key({:ec, "P-256"})
      config = trust_wallet_provider(config, provider)
      headers = wallet_attestation_headers(provider, instance, "confidential-1", %{"exp" => 0})

      assert {:error, %OAuthError{error: :use_fresh_attestation, status: 400, headers: []}} =
               authenticate(headers, %{}, config, allow_public: false)
    end

    test "requires both headers and rejects mixing with another authentication method", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      config = trust_wallet_provider(config, wallet_provider_key)
      headers = wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1")

      headers
      |> Map.put(:oauth_client_attestation_pop, [])
      |> authenticate(%{}, config, allow_public: false)
      |> assert_generic_invalid_client()

      assert {:error, %OAuthError{error: :invalid_request}} =
               headers
               |> Map.put(:authorization, basic("confidential-1", "s3cr3t"))
               |> authenticate(%{}, config, allow_public: false)
    end

    test "absent attestation headers leave Basic authentication unchanged", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      config = config |> trust_wallet_provider(wallet_provider_key) |> registered_method_config(:client_secret_basic)

      assert {:ok, %Result{method: :client_secret_basic}} =
               authenticate(basic("confidential-1", "s3cr3t"), %{}, config, allow_public: false)
    end

    test "unexpected replay callback results fail loudly instead of impersonating attestation replay", %{
      config: config
    } do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      headers = wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1")

      for invalid <- [nil, :unexpected, {:error, :storage_unavailable}] do
        configured = %{
          trust_wallet_provider(config, wallet_provider_key)
          | replay_check: fn _key, _ttl -> invalid end
        }

        assert_raise ArgumentError,
                     ~r/:replay_check must return :ok or \{:error, :replay\}/,
                     fn -> authenticate(headers, %{}, configured, allow_public: false) end
      end
    end

    test "only the exact replay result is classified as attestation replay", %{config: config} do
      wallet_provider_key = JOSE.JWK.generate_key({:ec, "P-256"})
      instance_key = JOSE.JWK.generate_key({:ec, "P-256"})
      test_process = self()

      configured = %{
        trust_wallet_provider(config, wallet_provider_key)
        | replay_check: fn _key, _ttl ->
            send(test_process, :attestation_replay_checked)
            {:error, :replay}
          end
      }

      assert_generic_invalid_client(
        authenticate(
          wallet_attestation_headers(wallet_provider_key, instance_key, "confidential-1"),
          %{},
          configured,
          allow_public: false
        )
      )

      assert_received :attestation_replay_checked
    end
  end

  describe "revocation endpoint client-authentication policy" do
    test "allows public and registered confidential methods and gives Basic precedence over body credentials", %{
      config: config
    } do
      policy = Policy.for_endpoint(config, :revocation)

      assert policy.allow_public == true
      assert policy.assertion_audiences == [config.issuer]

      assert policy.allowed_methods == [
               :client_secret_basic,
               :client_secret_post,
               :private_key_jwt,
               :attest_jwt_client_auth,
               :tls_client_auth,
               :self_signed_tls_client_auth,
               :none
             ]

      assert policy.basic_precedence == true
      assert policy.honor_configured_methods == true

      assert {:ok, %Result{client_id: "public-1", method: :none}} =
               ClientAuthentication.authenticate(
                 [],
                 %{"client_id" => "public-1"},
                 %{config | token_endpoint_auth_methods_supported: ["none"]},
                 policy
               )

      assert {:ok, %Result{method: :client_secret_basic}} =
               ClientAuthentication.authenticate(
                 basic("confidential-1", "s3cr3t"),
                 %{
                   "client_id" => "confidential-1",
                   "client_secret" => "wrong",
                   "client_assertion" => "ignored"
                 },
                 config,
                 policy
               )

      assert {:ok, %Result{method: :client_secret_post}} =
               ClientAuthentication.authenticate(
                 [],
                 %{"client_id" => "confidential-1", "client_secret" => "s3cr3t"},
                 registered_method_config(config, :client_secret_post),
                 policy
               )

      assert {:error, %OAuthError{error: :invalid_client}} =
               ClientAuthentication.authenticate(
                 [],
                 %{
                   "client_id" => "confidential-1",
                   "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
                   "client_assertion" => "not-used-by-revocation"
                 },
                 config,
                 policy
               )
    end
  end

  defp authenticate(headers, params, config, opts) do
    policy = %Policy{
      allow_public: Keyword.fetch!(opts, :allow_public),
      assertion_audiences: [config.issuer],
      assertion_max_lifetime: 300,
      assertion_signing_algs:
        Keyword.get(opts, :assertion_signing_algs, config.client_auth_signing_algs || Attesto.SigningAlg.fapi_algs()),
      assertion_enforce_fapi_alg_policy:
        Keyword.get(opts, :assertion_enforce_fapi_alg_policy, config.client_auth_enforce_fapi_alg_policy)
    }

    ClientAuthentication.authenticate(headers, params, config, policy)
  end

  defp registered_method_config(config, method) do
    %{
      config
      | client_auth_method: fn
          %{public?: true} -> "none"
          _client -> method
        end
    }
  end

  defp basic(client_id, secret) do
    ["Basic " <> Base.encode64("#{client_id}:#{secret}")]
  end

  defp mtls_headers(der, opts \\ []) do
    %{
      authorization: [],
      oauth_client_attestation: [],
      oauth_client_attestation_pop: [],
      client_certificate: %{
        der: der,
        source: :tls_socket,
        proof_of_possession: true,
        chain_validated: Keyword.get(opts, :chain_validated, true)
      }
    }
  end

  defp mtls_certificate_der(dns \\ "client.example.com") do
    extension = {:Extension, {2, 5, 29, 17}, false, [{:dNSName, String.to_charlist(dns)}]}

    :public_key.pkix_test_data(%{
      root: [],
      intermediates: [],
      peer: [extensions: [extension]]
    })[:cert]
  end

  defp assert_generic_invalid_client(result) do
    assert {:error,
            %OAuthError{
              error: :invalid_client,
              error_description: "client authentication failed"
            }} = result
  end

  defp assertion_params(jwk, alg) do
    %{
      "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
      "client_assertion" => client_assertion(jwk, "confidential-1", alg)
    }
  end

  defp client_assertion(jwk, client_id, alg \\ "ES256") do
    now = System.system_time(:second)

    claims = %{
      "iss" => client_id,
      "sub" => client_id,
      "aud" => "https://issuer.example",
      "iat" => now,
      "exp" => now + 60,
      "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    }

    header = %{"alg" => alg, "kid" => JOSE.JWK.thumbprint(jwk)}
    Attesto.JWS.sign_compact_jwk(jwk, header, claims)
  end

  defp trust_wallet_provider(config, wallet_provider_key) do
    %{config | trusted_wallet_provider_jwks: %{"keys" => [public_jwk(wallet_provider_key)]}}
  end

  defp wallet_attestation_headers(
         wallet_provider_key,
         instance_key,
         client_id,
         attestation_overrides \\ %{},
         pop_signing_key \\ nil,
         pop_overrides \\ %{}
       ) do
    now = System.system_time(:second)
    pop_signing_key = pop_signing_key || instance_key

    attestation_claims =
      Map.merge(
        %{
          "sub" => client_id,
          "iat" => now,
          "exp" => now + 300,
          "cnf" => %{"jwk" => public_jwk(instance_key)}
        },
        attestation_overrides
      )

    attestation =
      sign_jwt(
        wallet_provider_key,
        %{
          "alg" => "ES256",
          "typ" => "oauth-client-attestation+jwt",
          "kid" => JOSE.JWK.thumbprint(wallet_provider_key)
        },
        attestation_claims
      )

    pop =
      sign_jwt(
        pop_signing_key,
        %{"alg" => "ES256", "typ" => "oauth-client-attestation-pop+jwt"},
        Map.merge(
          %{
            "aud" => "https://issuer.example",
            "iat" => now,
            "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
          },
          pop_overrides
        )
      )

    %{
      authorization: [],
      oauth_client_attestation: [attestation],
      oauth_client_attestation_pop: [pop]
    }
  end

  defp sign_jwt(jwk, header, claims) do
    {_header, compact} = jwk |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    compact
  end

  defp public_jwk(jwk, overrides \\ %{}) do
    {_kty, map} = JOSE.JWK.to_public_map(jwk)

    Map.merge(
      map,
      Map.merge(%{"kid" => JOSE.JWK.thumbprint(jwk), "alg" => "ES256", "use" => "sig"}, overrides)
    )
  end

  defp enable_ed448_support do
    previous = JOSE.crypto_fallback()
    JOSE.crypto_fallback(true)
    on_exit(fn -> JOSE.crypto_fallback(previous) end)
  end

  defp normalize_lookup({:ok, client}), do: {:ok, client}
  defp normalize_lookup(:error), do: {:error, :not_found}
end
