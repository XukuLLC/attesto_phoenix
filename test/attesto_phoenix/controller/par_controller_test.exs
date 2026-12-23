defmodule AttestoPhoenix.Controller.PARControllerTest do
  use ExUnit.Case, async: false

  import Plug.Conn, only: [put_private: 3]
  import Plug.Test, only: []

  alias Attesto.RequestObject.Policy
  alias AttestoPhoenix.ClientIdMetadata.Cache.ETS, as: CimdCache
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.PARController
  alias AttestoPhoenix.Store.PAR.ETS

  @endpoint_path "/oauth/par"
  @client %{id: "confidential-1", secret: "s3cr3t"}
  @public_client %{id: "public-1", public?: true}

  # A stub CIMD fetcher serving canned documents keyed by URL (no socket / no
  # SSRF), used by the CIMD private_key_jwt PAR test.
  defmodule CimdFetcher do
    @moduledoc false
    @behaviour AttestoPhoenix.ClientIdMetadata.Fetcher

    @impl true
    def fetch(url, _opts) do
      case Agent.get(__MODULE__, &Map.get(&1, url)) do
        nil -> {:error, {:status, 404}}
        body -> {:ok, %{body: body, cache_control: []}}
      end
    end
  end

  defmodule StubKeystore do
    @moduledoc false
  end

  defmodule StubRepo do
    @moduledoc false
  end

  defmodule PARStore do
    @moduledoc false
    @behaviour AttestoPhoenix.PARStore

    @table :"#{__MODULE__}.Requests"

    def reset do
      if :ets.whereis(@table) == :undefined do
        :ets.new(@table, [:set, :public, :named_table])
      else
        :ets.delete_all_objects(@table)
      end
    end

    @impl true
    def put(request_uri, params, ttl) do
      true = :ets.insert(@table, {request_uri, params, ttl})
      :ok
    end

    @impl true
    def fetch(request_uri) do
      case :ets.lookup(@table, request_uri) do
        [{^request_uri, params, _ttl}] -> {:ok, params}
        [] -> :error
      end
    end

    @impl true
    def take(request_uri) do
      case :ets.take(@table, request_uri) do
        [{^request_uri, params, _ttl}] -> {:ok, params}
        [] -> :error
      end
    end

    def lookup(request_uri) do
      case :ets.lookup(@table, request_uri) do
        [{^request_uri, params, ttl}] -> {:ok, params, ttl}
        [] -> :error
      end
    end

    def count, do: :ets.info(@table, :size)
  end

  setup context do
    PARStore.reset()
    registered_auth_method = context[:registered_auth_method] || :client_secret_basic

    put_config(
      issuer: "https://issuer.example",
      audience: "https://api.example.com",
      keystore: StubKeystore,
      repo: StubRepo,
      load_client: fn
        "confidential-1" -> {:ok, @client}
        "public-1" -> {:ok, @public_client}
        _ -> {:error, :not_found}
      end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn
        %{secret: secret}, given -> secret == given
        _unknown, _given -> false
      end,
      load_principal: fn _ -> {:error, :not_found} end,
      client_id: fn client -> client.id end,
      client_auth_method: fn
        @public_client -> "none"
        _client -> registered_auth_method
      end,
      client_public?: fn client -> Map.get(client, :public?, false) end,
      # RFC 9126 §2.1 step 3: the PAR endpoint validates the pushed request as
      # the authorization endpoint would, so the client's registered redirect
      # URIs must resolve for the exact-match check (RFC 6749 §3.1.2.3).
      client_redirect_uris: fn _client -> ["https://client.example/cb"] end,
      par_store: PARStore,
      par_ttl: 45,
      replay_check: fn _key, _ttl -> :ok end,
      require_https: false
    )

    :ok
  end

  for parameter <- ~w(redirect_uri response_type scope state nonce code_challenge
                       code_challenge_method prompt acr_values response_mode id_token_hint
                       login_hint dpop_jkt request request_uri claims max_age),
      {kind, value} <- [list: ["x"], map: %{"value" => "x"}] do
    test "PAR refuses #{parameter} as #{kind} before storing the request" do
      params = Map.put(auth_params(), unquote(parameter), unquote(Macro.escape(value)))
      credentials = Base.encode64("confidential-1:s3cr3t")

      result =
        conn(:post, @endpoint_path, params)
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> PARController.create(params)

      assert result.status == 400
      assert JSON.decode!(result.resp_body)["error"] == "invalid_request"
      assert PARStore.count() == 0
    end
  end

  test "PAR dispatch accepts repeated plain resources" do
    resource = "https://api.example/resource"
    body = URI.encode_query(Map.to_list(auth_params()) ++ [{"resource", resource}, {"resource", resource}])
    credentials = Base.encode64("confidential-1:s3cr3t")

    result =
      conn(:post, @endpoint_path, body)
      |> Plug.Conn.put_req_header("content-type", "application/x-www-form-urlencoded")
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> Plug.Parsers.call(
        Plug.Parsers.init(
          parsers: [:urlencoded],
          body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []}
        )
      )
      |> PARController.call(:create)

    assert result.status == 201
    assert PARStore.count() == 1
  end

  test "stores a pushed authorization request authenticated with client_secret_basic" do
    params = auth_params()
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert body["expires_in"] == 45
    assert body["request_uri"] =~ "urn:ietf:params:oauth:request_uri:"

    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
    assert stored["redirect_uri"] == "https://client.example/cb"
    refute Map.has_key?(stored, "client_secret")
  end

  test "stores a pushed authorization request from a registered public client" do
    params = Map.put(auth_params(), "client_id", "public-1")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == "public-1"
    assert stored["redirect_uri"] == "https://client.example/cb"
  end

  test "does not let a confidential client use the public-client path" do
    params = auth_params()
    conn = :post |> conn(@endpoint_path, params) |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  test "rejects an unknown client on the public-client path" do
    params = Map.put(auth_params(), "client_id", "unknown-public")
    conn = :post |> conn(@endpoint_path, params) |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  test "rejects query parameters before client authentication" do
    put_config(load_client: fn _client_id -> flunk("client lookup must not run for query parameters") end)

    params = auth_params()
    credentials = Base.encode64("confidential-1:s3cr3t")

    for query <- ["request=leaked", "redirect_uri=https%3A%2F%2Fevil.example", "client_secret=leaked"] do
      conn =
        :post
        |> conn(@endpoint_path <> "?" <> query, params)
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> PARController.create(params)

      assert conn.status == 400

      assert JSON.decode!(conn.resp_body) == %{
               "error" => "invalid_request",
               "error_description" => "request parameters must be sent in the request body, not the query string"
             }
    end
  end

  test "stores the authenticated client_id when a redundant matching client_id is in the body" do
    # RFC 6749 §2.3.1: the Basic userid is the authoritative client_id; a body
    # client_id is mere identification and is honoured only when it agrees.
    # The stored record always carries the authenticated client_id, never a
    # body-supplied value.
    params = Map.put(auth_params(), "client_id", "confidential-1")
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
  end

  test "stores a Basic-authenticated pushed request that omits client_id from the body" do
    params = Map.delete(auth_params(), "client_id")
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
    assert stored["redirect_uri"] == "https://client.example/cb"
  end

  test "rejects a body client_id that conflicts with the Basic credentials (RFC 6749 §2.3.1)" do
    # An internally inconsistent request: a body client_id that disagrees with
    # the authoritative Basic userid is rejected before any secret verification.
    params = Map.put(auth_params(), "client_id", "body-supplied-client")
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
  end

  test "uses the default ETS PAR store when par_store is unset" do
    put_config(par_store: nil)

    params = auth_params()
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)

    assert {:ok, stored} = ETS.take(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
    assert stored["redirect_uri"] == "https://client.example/cb"
  end

  @tag registered_auth_method: :private_key_jwt
  test "uses the default ETS PAR store for private_key_jwt when par_store is unset" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(
      par_store: nil,
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      client_jwks: fn %{id: "confidential-1"} -> client_jwks end
    )

    params =
      Map.merge(auth_params(), %{
        "code_challenge" => "Z_P4EKbGwIkA01e3Y5fp4tMCvn_Ae5nUw7qY7XwkTrQ",
        "code_challenge_method" => "S256",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1")
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)

    assert {:ok, stored} = ETS.take(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
    assert stored["response_type"] == "code"
    assert stored["code_challenge_method"] == "S256"
    refute Map.has_key?(stored, "client_assertion")
    refute Map.has_key?(stored, "client_assertion_type")
  end

  @tag registered_auth_method: :private_key_jwt
  test "stores a pushed authorization request authenticated with private_key_jwt" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1")
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == "confidential-1"
    refute Map.has_key?(stored, "client_assertion")
    refute Map.has_key?(stored, "client_assertion_type")
  end

  @tag registered_auth_method: :private_key_jwt
  test "uses the usable registered client key with a signed request and DPoP proof" do
    key = JOSE.JWK.generate_key({:ec, "P-256"})
    put_config(client_jwks: fn _client -> mixed_jwks(key) end)
    request = signed_request_object(key, @client.id, request_claims())
    {proof, jkt} = dpop_proof()

    conn = push_private_key_request(@client.id, client_assertion(key, @client.id), request, proof)

    assert conn.status == 201, conn.resp_body

    assert {:ok, %{"request" => ^request, "dpop_jkt" => ^jkt}, _ttl} =
             PARStore.lookup(JSON.decode!(conn.resp_body)["request_uri"])
  end

  test "verifies a signed request with the usable key even without client assertion verification" do
    key = JOSE.JWK.generate_key({:ec, "P-256"})
    put_config(client_jwks: fn _client -> mixed_jwks(key) end)

    conn = par_with_request_object(signed_request_object(key, @client.id, request_claims()))

    assert conn.status == 201, conn.resp_body
  end

  for source <- ["jwks", "jwks_uri"] do
    test "uses the usable CIMD signing key from #{source}" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {client_id, claims} = put_client_jwks(unquote(source), mixed_jwks(key))
      request = signed_request_object(key, client_id, claims)
      conn = push_private_key_request(client_id, client_assertion(key, client_id), request)

      assert conn.status == 201, conn.resp_body

      assert {:ok, %{"client_id" => ^client_id, "request" => ^request}, _ttl} =
               PARStore.lookup(JSON.decode!(conn.resp_body)["request_uri"])
    end
  end

  for {source, non_object_request_error} <- [
        {:registered, "invalid_request_object"},
        {"jwks", "invalid_client"},
        {"jwks_uri", "request_not_supported"}
      ] do
    @tag registered_auth_method: :private_key_jwt
    test "#{source} rejects a kid naming an unsupported key in either JWT" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})
      {client_id, claims} = put_client_jwks(unquote(source), mixed_jwks(key))
      request = signed_request_object(key, client_id, claims)
      assertion = client_assertion(key, client_id)

      for kid <- ["unknown-kty", "unknown-akp-alg"] do
        bad_assertion = client_assertion(key, client_id, %{}, "ES256", kid)
        assert_par_error(push_private_key_request(client_id, bad_assertion, request), "invalid_client")

        bad_request = signed_request_object(key, client_id, claims, %{"kid" => kid})
        assert_par_error(push_private_key_request(client_id, assertion, bad_request), "invalid_request_object")
      end
    end

    for {malformed, request_error} <- [
          {:wrong_key_ops_type, "invalid_request_object"},
          {:non_object, non_object_request_error}
        ] do
      @tag registered_auth_method: :private_key_jwt
      test "#{source} rejects a client assertion when the set contains #{malformed}" do
        key = JOSE.JWK.generate_key({:ec, "P-256"})
        {client_id, claims} = put_client_jwks(unquote(source), mixed_jwks(key, unquote(malformed)))
        request = signed_request_object(key, client_id, claims)

        conn = push_private_key_request(client_id, client_assertion(key, client_id), request)

        assert_par_error(conn, "invalid_client")
      end

      test "#{source} rejects a signed request object when the set contains #{malformed}" do
        key = JOSE.JWK.generate_key({:ec, "P-256"})
        {client_id, claims} = put_client_jwks(unquote(source), mixed_jwks(key, unquote(malformed)))
        request = signed_request_object(key, client_id, claims)

        assert_par_error(push_signed_request(client_id, request), unquote(request_error))
      end
    end
  end

  @tag registered_auth_method: :private_key_jwt
  test "rejects a weak PS256 private_key_jwt under the default FAPI policy" do
    client_key = JOSE.JWK.generate_key({:rsa, 1024})
    client_jwks = %{"keys" => [public_jwk(client_key, %{"alg" => "PS256"})]}
    put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1", %{}, "PS256")
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  # CIMD (draft-ietf-oauth-client-id-metadata-document-03): a CIMD client may
  # push an authorization request using the method declared by its metadata.
  # This case uses private_key_jwt. The pushed request is validated against the
  # document's own `redirect_uris` (RFC 9700), not the host
  # `:client_redirect_uris` callback.
  test "stores a pushed request from a CIMD client authenticated with private_key_jwt" do
    cimd_client_id = "https://app.example/clients/par.json"
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})

    doc = %{
      "client_id" => cimd_client_id,
      "redirect_uris" => ["https://app.example/cb"],
      "token_endpoint_auth_method" => "private_key_jwt",
      "jwks" => %{"keys" => [public_jwk(client_key)]}
    }

    {:ok, _} =
      start_supervised(%{
        id: CimdFetcher,
        start: {Agent, :start_link, [fn -> %{cimd_client_id => JSON.encode!(doc)} end, [name: CimdFetcher]]}
      })

    put_config(client_id_metadata: [enabled: true, fetcher: CimdFetcher, cache: CimdCache])

    params =
      Map.merge(auth_params(), %{
        "client_id" => cimd_client_id,
        "redirect_uri" => "https://app.example/cb",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, cimd_client_id)
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["client_id"] == cimd_client_id
    assert stored["redirect_uri"] == "https://app.example/cb"
  end

  # The same request-object rule at PAR: a server with no :client_jwks serves
  # a document client from the keys its document carries.
  describe "a CIMD client's pushed request object on a server with no :client_jwks" do
    # A client id per test: the document cache is shared across the node.
    defp push_cimd_request_object(document_key, signing_key) do
      client_id = "https://app.example/clients/par-request-#{System.unique_integer([:positive])}.json"

      doc = %{
        "client_id" => client_id,
        "redirect_uris" => ["https://app.example/cb"],
        "token_endpoint_auth_method" => "private_key_jwt",
        "jwks" => %{"keys" => [public_jwk(document_key)]}
      }

      {:ok, _} =
        start_supervised(%{
          id: CimdFetcher,
          start: {Agent, :start_link, [fn -> %{client_id => JSON.encode!(doc)} end, [name: CimdFetcher]]}
        })

      put_config(client_id_metadata: [enabled: true, fetcher: CimdFetcher, cache: CimdCache])

      claims =
        Map.merge(request_claims(), %{
          "iss" => client_id,
          "client_id" => client_id,
          "redirect_uri" => "https://app.example/cb"
        })

      request = signed_request_object(signing_key, client_id, claims, %{"typ" => "oauth-authz-req+jwt"})

      params = %{
        "client_id" => client_id,
        "request" => request,
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(document_key, client_id)
      }

      {client_id, :post |> conn(@endpoint_path, params) |> PARController.create(params)}
    end

    test "a validly signed object is verified against the document's keys and stored" do
      key = JOSE.JWK.generate_key({:ec, "P-256"})

      {client_id, conn} = push_cimd_request_object(key, key)

      assert conn.status == 201
      assert {:ok, stored, _ttl} = PARStore.lookup(JSON.decode!(conn.resp_body)["request_uri"])
      assert stored["client_id"] == client_id
      assert stored["redirect_uri"] == "https://app.example/cb"
    end

    test "an object signed by a key the document does not carry is invalid_request_object" do
      document_key = JOSE.JWK.generate_key({:ec, "P-256"})
      other_key = JOSE.JWK.generate_key({:ec, "P-256"})

      {_client_id, conn} = push_cimd_request_object(document_key, other_key)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request_object"
    end
  end

  test "rejects a cross-origin CIMD redirect at PAR before storing the request" do
    cimd_client_id = "https://cross-origin-app.example/clients/par.json"
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})

    doc = %{
      "client_id" => cimd_client_id,
      "redirect_uris" => ["https://other.example/cb"],
      "token_endpoint_auth_method" => "private_key_jwt",
      "jwks" => %{"keys" => [public_jwk(client_key)]}
    }

    {:ok, _} =
      start_supervised(%{
        id: CimdFetcher,
        start: {Agent, :start_link, [fn -> %{cimd_client_id => JSON.encode!(doc)} end, [name: CimdFetcher]]}
      })

    put_config(client_id_metadata: [enabled: true, fetcher: CimdFetcher, cache: CimdCache])

    params =
      Map.merge(auth_params(), %{
        "client_id" => cimd_client_id,
        "redirect_uri" => "https://other.example/cb",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, cimd_client_id)
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
    assert PARStore.count() == 0
  end

  test "returns HTTP 503 temporarily_unavailable on transient CIMD fetch error at PAR" do
    defmodule TransientCimdFetcher do
      @moduledoc false
      @behaviour AttestoPhoenix.ClientIdMetadata.Fetcher

      def fetch(_url, _opts), do: {:error, {:status, 503}}
    end

    defmodule TransientCimdCache do
      @moduledoc false
      @behaviour AttestoPhoenix.ClientIdMetadata.Cache

      def get(_url), do: :miss
      def put(_url, _meta, _exp), do: :ok
    end

    cimd_client_id = "https://app.example/clients/#{System.unique_integer([:positive])}/transient.json"
    put_config(client_id_metadata: [enabled: true, fetcher: TransientCimdFetcher, cache: TransientCimdCache])

    params =
      Map.merge(auth_params(), %{
        "client_id" => cimd_client_id,
        "redirect_uri" => "https://app.example/cb"
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 503
    assert JSON.decode!(conn.resp_body)["error"] == "temporarily_unavailable"
    assert PARStore.count() == 0
  end

  test "stores the verified DPoP proof thumbprint for sender-constrained PAR" do
    params = auth_params()
    credentials = Base.encode64("confidential-1:s3cr3t")
    {proof, jkt} = dpop_proof()

    conn =
      params
      |> https_post()
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> Plug.Conn.put_req_header("dpop", proof)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["dpop_jkt"] == jkt
  end

  test "accepts an explicit PAR dpop_jkt only when it matches the DPoP proof" do
    credentials = Base.encode64("confidential-1:s3cr3t")
    {proof, jkt} = dpop_proof()
    params = Map.put(auth_params(), "dpop_jkt", jkt)

    conn =
      params
      |> https_post()
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> Plug.Conn.put_req_header("dpop", proof)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["dpop_jkt"] == jkt
  end

  test "stores an explicit PAR dpop_jkt without requiring a PAR DPoP proof" do
    credentials = Base.encode64("confidential-1:s3cr3t")
    {_proof, jkt} = dpop_proof()
    params = Map.put(auth_params(), "dpop_jkt", jkt)

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 201
    body = JSON.decode!(conn.resp_body)
    assert {:ok, stored, 45} = PARStore.lookup(body["request_uri"])
    assert stored["dpop_jkt"] == jkt
  end

  test "rejects an explicit PAR dpop_jkt that mismatches the DPoP proof" do
    credentials = Base.encode64("confidential-1:s3cr3t")
    {proof, _jkt} = dpop_proof()
    {_other_proof, other_jkt} = dpop_proof()
    params = Map.put(auth_params(), "dpop_jkt", other_jkt)

    conn =
      params
      |> https_post()
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> Plug.Conn.put_req_header("dpop", proof)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
  end

  @tag registered_auth_method: :private_key_jwt
  test "accepts private_key_jwt assertion audience set to issuer" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1", %{"aud" => "https://issuer.example"})
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
  end

  @tag registered_auth_method: :private_key_jwt
  test "rejects a private_key_jwt assertion audienced to the PAR endpoint URL (FAPI: issuer only)" do
    # FAPI 2.0 §5.3.2.1 requires the client-assertion `aud` to be the issuer
    # identifier; the concrete endpoint URL must NOT be accepted (conformance
    # FAPI2SPFinalPAREndpointAsAudienceFails).
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" =>
          client_assertion(client_key, "confidential-1", %{
            "aud" => "https://issuer.example/oauth/par"
          })
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  @tag registered_auth_method: :private_key_jwt
  test "rejects private_key_jwt assertion audience that is neither the issuer nor the endpoint" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(client_jwks: fn %{id: "confidential-1"} -> client_jwks end)

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1", %{"aud" => "https://other.example"})
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  @tag registered_auth_method: :private_key_jwt
  test "rejects replayed private_key_jwt assertions" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}
    assertion = client_assertion(client_key, "confidential-1")

    put_config(
      client_jwks: fn %{id: "confidential-1"} -> client_jwks end,
      replay_check: replay_once()
    )

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => assertion
      })

    first =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert first.status == 201

    second =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert second.status == 400
    assert JSON.decode!(second.resp_body)["error"] == "invalid_client"
  end

  @tag registered_auth_method: :private_key_jwt
  test "rejects client_secret_basic when configured for private_key_jwt only" do
    put_config(token_endpoint_auth_methods_supported: ["private_key_jwt"])

    params = auth_params()
    credentials = Base.encode64("confidential-1:s3cr3t")

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_client"
  end

  @tag registered_auth_method: :private_key_jwt
  test "allows private_key_jwt when configured for private_key_jwt only" do
    client_key = JOSE.JWK.generate_key({:ec, "P-256"})
    client_jwks = %{"keys" => [public_jwk(client_key)]}

    put_config(
      token_endpoint_auth_methods_supported: ["private_key_jwt"],
      client_jwks: fn %{id: "confidential-1"} -> client_jwks end
    )

    params =
      Map.merge(auth_params(), %{
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => client_assertion(client_key, "confidential-1")
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 201
  end

  test "rejects multiple client authentication methods" do
    params =
      Map.merge(auth_params(), %{
        "client_secret" => "s3cr3t",
        "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
        "client_assertion" => "header.body.sig"
      })

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
  end

  test "rejects unknown clients without revealing existence" do
    params = Map.merge(auth_params(), %{"client_id" => "missing", "client_secret" => "anything"})

    conn =
      :post
      |> conn(@endpoint_path, params)
      |> PARController.create(params)

    assert conn.status == 400
    body = JSON.decode!(conn.resp_body)
    assert body["error"] == "invalid_client"
    assert body["error_description"] == "client authentication failed"
  end

  describe "PAR-time request object verification (FAPI Message Signing 2.0 §5.3.1)" do
    test "default policy accepts a signed request object without nbf/exp" do
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(request_key)]} end)

      request =
        signed_request_object(
          request_key,
          "confidential-1",
          Map.drop(request_claims(), ["nbf", "exp"])
        )

      conn = par_with_request_object(request)

      assert conn.status == 201
    end

    test "FAPI policy accepts a compliant signed request object at the PAR endpoint" do
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(request_key)]} end,
        request_object_policy: Policy.fapi_message_signing()
      )

      request =
        signed_request_object(request_key, "confidential-1", request_claims(), %{
          "typ" => "oauth-authz-req+jwt"
        })

      conn = par_with_request_object(request)

      assert conn.status == 201
    end

    test "FAPI policy rejects a non-compliant signed request object AT the PAR endpoint" do
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(
        client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(request_key)]} end,
        request_object_policy: Policy.fapi_message_signing()
      )

      # Missing nbf under the FAPI profile: PAR itself must reject it, not defer
      # the rejection to /authorize.
      request =
        signed_request_object(
          request_key,
          "confidential-1",
          Map.delete(request_claims(), "nbf"),
          %{
            "typ" => "oauth-authz-req+jwt"
          }
        )

      conn = par_with_request_object(request)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request_object"
    end

    test "FAPI policy rejects a PAR that carries no signed request object" do
      # FAPI 2.0 Message Signing §5.3.1: the profile mandates a signed request
      # object, so a plain PAR (parameters in the body, no `request`) is rejected
      # at the PAR endpoint rather than stored as a plain pushed request. A
      # required-request-object policy needs :client_jwks (enforced at boot).
      put_config(
        request_object_policy: Policy.fapi_message_signing(),
        client_jwks: fn %{id: "confidential-1"} -> %{"keys" => []} end
      )

      params = auth_params()
      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> PARController.create(params)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
    end

    test "the default (generic) policy still stores a plain PAR with no request object" do
      # Generic OpenID Connect §6.1: signed request objects are optional, so a
      # plain PAR remains valid and is stored.
      params = auth_params()
      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> PARController.create(params)

      assert conn.status == 201
    end

    test "stores the verified request-object params, not the unsigned body params (RFC 9101 §6.3)" do
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(request_key)]} end)

      # The signed object grants only "openid"; the unsigned body claims more and
      # carries a state the object omits. The stored record must reflect the
      # signed object, never the unsigned body values.
      request =
        signed_request_object(
          request_key,
          "confidential-1",
          Map.put(request_claims(), "scope", "openid")
        )

      params =
        Map.merge(auth_params(), %{"request" => request, "scope" => "openid profile admin"})

      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        :post
        |> conn(@endpoint_path, params)
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> PARController.create(params)

      assert conn.status == 201
      assert {:ok, stored, 45} = PARStore.lookup(JSON.decode!(conn.resp_body)["request_uri"])
      assert stored["scope"] == "openid"
      refute Map.has_key?(stored, "state")
    end

    test "a signed dpop_jkt that disagrees with the presented DPoP proof is rejected" do
      # RFC 9101 §6.3 + RFC 9449: the signed request object's dpop_jkt is
      # authoritative, so a presented proof for a different key is a mismatch -
      # the body's (absent) dpop_jkt must not let the proof override the signed
      # value. Verifying the object before DPoP reconciliation makes this so.
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      put_config(client_jwks: fn %{id: "confidential-1"} -> %{"keys" => [public_jwk(request_key)]} end)

      {proof, _proof_jkt} = dpop_proof()
      signed_jkt = JOSE.JWK.thumbprint(JOSE.JWK.generate_key({:ec, "P-256"}))

      request =
        signed_request_object(
          request_key,
          "confidential-1",
          Map.put(request_claims(), "dpop_jkt", signed_jkt)
        )

      params = Map.put(auth_params(), "request", request)
      credentials = Base.encode64("confidential-1:s3cr3t")

      conn =
        params
        |> https_post()
        |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
        |> Plug.Conn.put_req_header("dpop", proof)
        |> PARController.create(params)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_dpop_proof"
    end

    test "a server with no :client_jwks answers a pushed request object request_not_supported" do
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      # The default (generic) policy permits a host with no :client_jwks (request
      # objects are optional). Such a server does not support the `request`
      # parameter and advertises `request_parameter_supported: false`, so a
      # pushed object is refused with the code OIDC Core §3.1.2.6 gives for
      # that, not trusted and not called invalid. (A policy that REQUIRES
      # request objects without :client_jwks is rejected at boot; see
      # AttestoPhoenix.ConfigTest.)

      request =
        signed_request_object(request_key, "confidential-1", request_claims(), %{
          "typ" => "oauth-authz-req+jwt"
        })

      conn = par_with_request_object(request)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "request_not_supported"
    end

    test "a supporting server answers a client that has no keys invalid_request_object" do
      put_config(client_jwks: fn %{id: "confidential-1"} -> nil end)
      request_key = JOSE.JWK.generate_key({:ec, "P-256"})

      request =
        signed_request_object(request_key, "confidential-1", request_claims(), %{
          "typ" => "oauth-authz-req+jwt"
        })

      conn = par_with_request_object(request)

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request_object"
    end

    test "a repeated request parameter is invalid_request (RFC 6749 §3.1)" do
      conn = par_with_request_object(["a.b.c", "d.e.f"])

      assert conn.status == 400
      assert JSON.decode!(conn.resp_body)["error"] == "invalid_request"
    end

    test "an empty request parameter counts as omitted" do
      conn = par_with_request_object("")

      assert conn.status == 201
    end
  end

  defp request_claims do
    now = System.system_time(:second)

    %{
      "iss" => "confidential-1",
      "aud" => "https://issuer.example",
      "client_id" => "confidential-1",
      "redirect_uri" => "https://client.example/cb",
      "response_type" => "code",
      "scope" => "openid",
      "code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      "code_challenge_method" => "S256",
      "nbf" => now,
      "exp" => now + 300
    }
  end

  defp signed_request_object(jwk, _client_id, claims, header_overrides \\ %{}) do
    header = Map.merge(%{"alg" => "ES256", "kid" => JOSE.JWK.thumbprint(jwk)}, header_overrides)
    {_header, compact} = jwk |> JOSE.JWT.sign(header, claims) |> JOSE.JWS.compact()
    compact
  end

  defp par_with_request_object(request) do
    params = Map.put(auth_params(), "request", request)
    credentials = Base.encode64("confidential-1:s3cr3t")

    :post
    |> conn(@endpoint_path, params)
    |> Plug.Conn.put_req_header("authorization", "Basic " <> credentials)
    |> PARController.create(params)
  end

  defp push_private_key_request(client_id, assertion, request, proof \\ nil) do
    params = %{
      "client_id" => client_id,
      "request" => request,
      "client_assertion_type" => Attesto.ClientAssertion.assertion_type(),
      "client_assertion" => assertion
    }

    conn = https_post(params)
    conn = if proof, do: Plug.Conn.put_req_header(conn, "dpop", proof), else: conn
    PARController.create(conn, params)
  end

  defp push_signed_request(client_id, request) when client_id == @client.id, do: par_with_request_object(request)

  defp push_signed_request(client_id, request) do
    params = %{"client_id" => client_id, "request" => request}
    params |> https_post() |> PARController.create(params)
  end

  defp assert_par_error(conn, error) do
    descriptions = %{
      "invalid_client" => "client authentication failed",
      "invalid_request_object" => "request object is invalid",
      "request_not_supported" => "request object is not supported"
    }

    assert conn.status == 400, conn.resp_body

    assert JSON.decode!(conn.resp_body) == %{
             "error" => error,
             "error_description" => Map.fetch!(descriptions, error)
           }

    assert PARStore.count() == 0
  end

  defp mixed_jwks(key, malformed \\ nil) do
    extra =
      case malformed do
        :wrong_key_ops_type -> [public_jwk(key, %{"kid" => "malformed", "key_ops" => "verify"})]
        :non_object -> [nil]
        nil -> []
      end

    %{
      "keys" => [
        public_jwk(key, %{"kid" => "unknown-kty", "kty" => "FutureKey"}),
        %{"kty" => "AKP", "alg" => "FutureAlg", "pub" => "AA", "kid" => "unknown-akp-alg"},
        public_jwk(key) | extra
      ]
    }
  end

  defp put_client_jwks(:registered, jwks) do
    put_config(client_jwks: fn _client -> jwks end)
    {@client.id, request_claims()}
  end

  defp put_client_jwks(source, jwks) do
    client_id = "https://app.example/clients/par-mixed-#{System.unique_integer([:positive])}.json"
    redirect_uri = "https://app.example/cb"
    uri = "https://app.example/keys.json"

    # Allow a push without an assertion to test request-object verification on its own.
    doc = %{
      "client_id" => client_id,
      "redirect_uris" => [redirect_uri],
      "token_endpoint_auth_methods_supported" => ["private_key_jwt", "none"],
      source => if(source == "jwks", do: jwks, else: uri)
    }

    responses = %{client_id => JSON.encode!(doc), uri => JSON.encode!(jwks)}

    start_supervised!(%{
      id: CimdFetcher,
      start: {Agent, :start_link, [fn -> responses end, [name: CimdFetcher]]}
    })

    put_config(client_id_metadata: [enabled: true, fetcher: CimdFetcher, cache: CimdCache])

    claims =
      Map.merge(request_claims(), %{"iss" => client_id, "client_id" => client_id, "redirect_uri" => redirect_uri})

    {client_id, claims}
  end

  defp auth_params do
    %{
      "client_id" => "confidential-1",
      "redirect_uri" => "https://client.example/cb",
      "response_type" => "code",
      "scope" => "openid profile",
      "state" => "state-123",
      "nonce" => "nonce-123",
      # PKCE is required (RFC 7636 / RFC 9700 §2.1.1); the PAR endpoint enforces
      # it at push time, so a complete pushed request carries it.
      "code_challenge" => "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      "code_challenge_method" => "S256"
    }
  end

  defp https_post(params) do
    %Plug.Conn{} = base = conn(:post, @endpoint_path, params)
    %{base | scheme: :https, host: "issuer.example", port: 443}
  end

  defp conn(method, path, params) do
    Plug.Test.conn(method, path, params)
    |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
  end

  defp dpop_proof do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    {_, public_jwk} = JOSE.JWK.to_public_map(jwk)

    payload = %{
      "htm" => "POST",
      "htu" => "https://issuer.example/oauth/par",
      "iat" => System.system_time(:second),
      "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
    }

    header = %{"alg" => "ES256", "typ" => "dpop+jwt", "jwk" => public_jwk}
    {_header, compact} = jwk |> JOSE.JWT.sign(header, payload) |> JOSE.JWS.compact()
    {compact, JOSE.JWK.thumbprint(jwk)}
  end

  defp client_assertion(jwk, client_id, overrides \\ %{}, alg \\ "ES256", kid \\ nil) do
    now = System.system_time(:second)

    claims =
      Map.merge(
        %{
          "iss" => client_id,
          "sub" => client_id,
          "aud" => "https://issuer.example",
          "iat" => now,
          "exp" => now + 60,
          "jti" => Base.url_encode64(:crypto.strong_rand_bytes(16), padding: false)
        },
        overrides
      )

    header = %{"alg" => alg, "kid" => kid || JOSE.JWK.thumbprint(jwk)}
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

  defp replay_once do
    fn key, _ttl ->
      process_key = {:client_assertion_replay, key}

      if Process.get(process_key) do
        {:error, :replay}
      else
        Process.put(process_key, true)
        :ok
      end
    end
  end

  @config_keys [AttestoPhoenix, AttestoPhoenix.Config]

  defp put_config(overrides) do
    prev_otp = Application.get_env(:attesto_phoenix, :otp_app)
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    for key <- @config_keys do
      current = Application.get_env(:attesto_phoenix, key, [])
      Application.put_env(:attesto_phoenix, key, Keyword.merge(current, overrides))
    end

    on_exit(fn ->
      for key <- @config_keys, do: Application.delete_env(:attesto_phoenix, key)

      if prev_otp do
        Application.put_env(:attesto_phoenix, :otp_app, prev_otp)
      else
        Application.delete_env(:attesto_phoenix, :otp_app)
      end
    end)
  end
end
