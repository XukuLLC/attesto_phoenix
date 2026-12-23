defmodule AttestoPhoenix.PresentationTestRouter do
  @moduledoc false
  use Phoenix.Router
  use AttestoPhoenix.Router

  alias AttestoPhoenix.Plug.PutConfig

  pipeline :wallet_protocol do
    plug PutConfig, otp_app: :attesto_phoenix

    plug Plug.Parsers,
      parsers: [:urlencoded, :json],
      pass: ["application/json", "application/x-www-form-urlencoded"],
      body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []},
      json_decoder: JSON
  end

  scope "/" do
    pipe_through :wallet_protocol
    attesto_routes(presentation: true)
  end
end

defmodule AttestoPhoenix.Controller.PresentationControllerTest do
  @moduledoc false

  use AttestoPhoenix.ConnCase, endpoint: AttestoPhoenix.PresentationTestRouter

  alias Attesto.{JWS, PresentationRequest, PresentationSession, SdJwtVc}
  alias Attesto.PresentationSessionStore.ETS, as: Store
  alias AttestoPhoenix.{Config, Verifier, X509TestCertificate}

  @issuer "https://issuer.example"
  @verifier_client_id "verifier-client-1"
  @query_id "identity"
  @rsa_signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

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

  defmodule EncryptionKeystore do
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

  defmodule ObservableKeystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem do
      opts = Application.fetch_env!(:attesto_phoenix, __MODULE__)
      send(Keyword.fetch!(opts, :observer), :presentation_signing_key_requested)
      Keyword.fetch!(opts, :signing_pem)
    end

    @impl true
    def verification_pems do
      opts = Application.fetch_env!(:attesto_phoenix, __MODULE__)
      [Keyword.fetch!(opts, :signing_pem)]
    end
  end

  setup do
    start_supervised!(Store)

    request_pem = X509TestCertificate.private_key_pem()
    request_jwk = public_jwk(request_pem)
    {encryption_pem, encryption_jwk} = keypair()
    {issuer_pem, issuer_jwk} = keypair()
    {holder_pem, holder_jwk} = keypair()

    Application.put_env(:attesto_phoenix, Keystore, signing_pem: request_pem)
    Application.put_env(:attesto_phoenix, EncryptionKeystore, signing_pem: encryption_pem)

    config_opts = [
      issuer: @issuer,
      audience: @issuer,
      keystore: Keystore,
      repo: __MODULE__.Repo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _, _ -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      principal_kinds: [Attesto.PrincipalKind.new("user", "ou_")],
      require_https: false,
      presentation_session_store: Store,
      verifier_encryption_keystore: EncryptionKeystore,
      verifier_client_id: @verifier_client_id
    ]

    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)
    Application.put_env(:attesto_phoenix, Config, config_opts)

    now = System.system_time(:second)

    vc =
      SdJwtVc.issue([iss: @issuer, vct: "identity", pem: issuer_pem],
        claims: %{"given_name" => "Alice", "family_name" => "Example"},
        cnf: %{"jwk" => holder_jwk},
        iat: now
      )

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, Keystore)
      Application.delete_env(:attesto_phoenix, EncryptionKeystore)
      Application.delete_env(:attesto_phoenix, ObservableKeystore)
      Application.delete_env(:attesto_phoenix, Config)
      Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    %{
      config: Config.new(config_opts),
      encryption_jwk: encryption_jwk,
      holder_pem: holder_pem,
      issuer_jwk: issuer_jwk,
      now: now,
      request_jwk: request_jwk,
      vc: vc
    }
  end

  test "request_uri serves the signed request object", %{conn: conn} = ctx do
    session = create_request(ctx)
    path = URI.parse(session.request_uri).path

    response = get(conn, path)

    assert response.status == 200
    assert response.resp_body == stored_request_object(session.id)
    assert get_resp_header(response, "content-type") == ["application/oauth-authz-req+jwt"]
    assert get_resp_header(response, "cache-control") == ["no-store"]
    assert get_resp_header(response, "pragma") == ["no-cache"]

    candidates = JWS.verification_candidates(ctx.request_jwk)
    assert {:ok, claims} = JWS.verify_strict(response.resp_body, candidates, claims_map?: true)
    assert claims["state"] == session.id
    assert claims["nonce"] == session.nonce
  end

  test "request_uri returns 404 for an unknown id", %{conn: conn, config: config} do
    path = Config.presentation_request_path(config) <> "/unknown"
    response = get(conn, path)

    assert response.status == 404
    assert get_resp_header(response, "cache-control") == ["no-store"]
  end

  test "direct_post verifies a form-encoded vp_token and exposes the host result", %{conn: conn} = ctx do
    session = create_request(ctx)
    vp_token = valid_vp_token(ctx, session.nonce)

    response = post_response(conn, ctx.config, session.id, JSON.encode!(vp_token))

    assert response.status == 200
    response_code = response_code(response)
    refute response_code == session.id

    assert get_resp_header(response, "cache-control") == ["no-store"]
    assert :error = Verifier.presentation_result(ctx.config, session.id)

    assert {:ok, %{@query_id => [result]}} =
             Verifier.presentation_result(ctx.config, response_code)

    assert result.vct == "identity"
    assert result.iss == @issuer
    assert result.claims["given_name"] == "Alice"
  end

  test "x509_san_dns verifies a vp_token bound to the effective client id", %{conn: conn} = ctx do
    dns = "verifier.example"
    client_id = "x509_san_dns:" <> dns
    config = configure_x509(ctx.config, dns)
    ctx = %{ctx | config: config}
    session = create_request(ctx)
    vp_token = valid_vp_token(ctx, session.nonce, client_id)

    response = post_response(conn, config, session.id, JSON.encode!(vp_token))

    assert response.status == 200

    assert {:ok, %{@query_id => [result]}} =
             Verifier.presentation_result(config, response_code(response))

    assert result.claims["given_name"] == "Alice"
  end

  test "direct_post accepts a JSON-object vp_token", %{conn: conn} = ctx do
    session = create_request(ctx)
    vp_token = valid_vp_token(ctx, session.nonce)

    response = post_json_response(conn, ctx.config, session.id, vp_token)

    assert response.status == 200

    assert {:ok, %{@query_id => [_result]}} =
             Verifier.presentation_result(ctx.config, response_code(response))
  end

  test "direct_post.jwt round-trips with an RSA main keystore and dedicated EC encryption key",
       %{conn: conn} = ctx do
    Application.put_env(:attesto_phoenix, Keystore, signing_pem: @rsa_signing_pem)
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    session = create_request(ctx)
    vp_token = valid_vp_token(ctx, session.nonce)
    rsa_public_jwk = public_jwk(@rsa_signing_pem)
    encryption_jwk = advertised_encryption_jwk(session.id, rsa_public_jwk)

    assert rsa_public_jwk["kty"] == "RSA"
    assert encryption_jwk["kty"] == "EC"
    assert encryption_jwk["crv"] == "P-256"
    # The response-encryption key is a fresh ephemeral EC key per request, keyed
    # by the session id (HAIP §5: verifiers MUST NOT reuse it) - not the static
    # keystore key.
    assert encryption_jwk["kid"] == session.id
    refute encryption_jwk["x"] == ctx.encryption_jwk["x"]
    refute Map.has_key?(encryption_jwk, "d")

    assert {:ok, protected} = JWS.peek_json(stored_request_object(session.id), :protected)
    assert protected["alg"] == "RS256"

    encrypted_response =
      encrypt_response(encryption_jwk, JSON.encode!(%{"vp_token" => vp_token, "state" => session.id}))

    response = post_encrypted_response(conn, config, encrypted_response)

    assert response.status == 200
    response_code = response_code(response)
    refute response_code == session.id

    assert {:ok, %{@query_id => [result]}} = Verifier.presentation_result(config, response_code)
    assert result.claims["given_name"] == "Alice"
  end

  test "direct_post.jwt rejects a protected kid that differs from the inner state", %{conn: conn} = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    keyed_session = create_request(ctx)
    other_session = create_request(ctx)
    encryption_jwk = advertised_encryption_jwk(keyed_session.id, ctx.request_jwk)

    encrypted_response =
      encrypt_response(
        encryption_jwk,
        JSON.encode!(%{
          "vp_token" => valid_vp_token(ctx, other_session.nonce),
          "state" => other_session.id
        })
      )

    response = post_encrypted_response(conn, config, encrypted_response)

    assert_invalid_request(response)
    assert_pending(keyed_session.id)
    assert_pending(other_session.id)
  end

  test "direct_post.jwt rejects a compressed (zip) JWE before decrypting - decompression-bomb guard",
       %{conn: conn} = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    session = create_request(ctx)

    # A `zip:"DEF"` JWE would have JOSE inflate a tiny ciphertext into GBs during
    # block_decrypt; the guard must reject on the protected header, before decrypt.
    response = post_encrypted_response(conn, config, zip_bomb_jwe())

    assert_invalid_request(response)
    assert_pending(session.id)
  end

  test "direct_post.jwt rejects malformed AES-GCM segments before decryption", %{conn: conn} = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    session = create_request(ctx)
    encryption_jwk = advertised_encryption_jwk(session.id, ctx.request_jwk)

    valid =
      encrypt_response(
        encryption_jwk,
        JSON.encode!(%{"vp_token" => valid_vp_token(ctx, session.nonce), "state" => session.id})
      )

    [_protected, "", iv, _ciphertext, tag] = String.split(valid, ".")
    {:ok, iv_bytes} = Base.url_decode64(iv, padding: false)
    {:ok, tag_bytes} = Base.url_decode64(tag, padding: false)

    malformed = [
      replace_jwe_segment(valid, 1, "AA"),
      replace_jwe_segment(valid, 2, encode64(binary_part(iv_bytes, 0, 11))),
      replace_jwe_segment(valid, 2, encode64(iv_bytes <> <<0>>)),
      replace_jwe_segment(valid, 4, ""),
      replace_jwe_segment(valid, 4, encode64(binary_part(tag_bytes, 0, 15))),
      replace_jwe_segment(valid, 4, encode64(tag_bytes <> <<0>>))
    ]

    Enum.reduce(malformed, conn, fn encrypted_response, request_conn ->
      response = post_encrypted_response(request_conn, config, encrypted_response)
      assert_invalid_request(response)
      assert_pending(session.id)
      recycle(response)
    end)
  end

  test "direct_post.jwt rejects an ephemeral key other than a public P-256 key before decrypting",
       %{conn: conn} = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    session = create_request(ctx)
    encryption_jwk = advertised_encryption_jwk(session.id, ctx.request_jwk)

    valid =
      encrypt_response(
        encryption_jwk,
        JSON.encode!(%{"vp_token" => valid_vp_token(ctx, session.nonce), "state" => session.id})
      )

    [protected | _rest] = String.split(valid, ".")
    header = protected |> Base.url_decode64!(padding: false) |> JSON.decode!()
    {_modules, x25519} = {:okp, :X25519} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_public_map()
    {_modules, p384} = {:ec, "P-384"} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_public_map()
    {_modules, p256_private} = {:ec, "P-256"} |> JOSE.JWK.generate_key() |> JOSE.JWK.to_map()

    # Without CRT members, JOSE before 1.11.13 recovered the primes of this
    # RSA key while parsing the header; the X25519 key made it loop forever.
    rsa_private = %{
      "kty" => "RSA",
      "n" => encode64(:crypto.strong_rand_bytes(256)),
      "e" => "AQAB",
      "d" => encode64(:crypto.strong_rand_bytes(255))
    }

    Enum.reduce([x25519, rsa_private, p384, p256_private], conn, fn epk, request_conn ->
      protected = header |> Map.put("epk", epk) |> JSON.encode!() |> encode64()
      response = post_encrypted_response(request_conn, config, replace_jwe_segment(valid, 0, protected))
      assert_invalid_request(response)
      assert_pending(session.id)
      recycle(response)
    end)
  end

  test "direct_post.jwt rejects separator floods without globally splitting them", %{conn: conn} = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    session = create_request(%{ctx | config: config})

    response = post_encrypted_response(conn, config, String.duplicate(".", 100_000))

    assert_invalid_request(response)
    assert_pending(session.id)
  end

  test "direct_post.jwt rejects undecryptable and plaintext responses without completion",
       %{
         conn: conn
       } = ctx do
    config = configure_response_mode(ctx.config, "direct_post.jwt")
    ctx = %{ctx | config: config}
    undecryptable = create_request(ctx)

    encrypted_response =
      post_encrypted_response(conn, config, "not.a.valid.compact.jwe")

    assert_invalid_request(encrypted_response)
    assert_pending(undecryptable.id)

    plaintext = create_request(ctx)

    plaintext_response =
      post_response(
        recycle(conn),
        config,
        plaintext.id,
        JSON.encode!(valid_vp_token(ctx, plaintext.nonce))
      )

    assert_invalid_request(plaintext_response)
    assert_pending(plaintext.id)
  end

  test "a session-level direct_post.jwt override rejects a plaintext submission even though the " <>
         "global response mode is direct_post",
       %{conn: conn} = ctx do
    # Global config mode is "direct_post" (plaintext allowed by default), but
    # this session was created with a per-session `response_mode:
    # "direct_post.jwt"` override, so it has an ephemeral response-encryption
    # key attached. A plaintext submission for THIS session must be rejected
    # - accepting it would silently downgrade the session's confidentiality
    # requirement - regardless of the global mode.
    assert Config.presentation_response_mode(ctx.config) == "direct_post"

    assert {:ok, session} =
             Verifier.create_presentation_request(ctx.config, %{
               dcql_query: dcql_query(),
               expected_query_ids: [@query_id],
               issuer_trust: {:issuer_jwks, ctx.issuer_jwk},
               response_mode: "direct_post.jwt"
             })

    vp_token = valid_vp_token(ctx, session.nonce)

    response = post_response(conn, ctx.config, session.id, JSON.encode!(vp_token))

    assert_invalid_request(response)
    assert_pending(session.id)
    assert :error = Verifier.presentation_result(ctx.config, session.id)
  end

  test "a session with no session-level override still accepts plaintext under the global direct_post mode",
       %{conn: conn} = ctx do
    assert Config.presentation_response_mode(ctx.config) == "direct_post"
    session = create_request(ctx)
    vp_token = valid_vp_token(ctx, session.nonce)

    response = post_response(conn, ctx.config, session.id, JSON.encode!(vp_token))

    assert response.status == 200

    assert {:ok, %{@query_id => [_result]}} =
             Verifier.presentation_result(ctx.config, response_code(response))
  end

  test "wrong nonce and audience return the same public error without completion", %{conn: conn} = ctx do
    wrong_nonce = create_request(ctx)

    nonce_response =
      post_response(
        conn,
        ctx.config,
        wrong_nonce.id,
        JSON.encode!(valid_vp_token(ctx, "wrong-nonce"))
      )

    assert_invalid_request(nonce_response)
    assert_pending(wrong_nonce.id)
    assert :error = Verifier.presentation_result(ctx.config, wrong_nonce.id)

    wrong_audience = create_request(ctx)

    audience_response =
      post_response(
        recycle(conn),
        ctx.config,
        wrong_audience.id,
        JSON.encode!(valid_vp_token(ctx, wrong_audience.nonce, "wrong-audience"))
      )

    assert_invalid_request(audience_response)
    assert_pending(wrong_audience.id)
    assert :error = Verifier.presentation_result(ctx.config, wrong_audience.id)
  end

  test "an invalid presentation is rejected before a response code is signed", %{conn: conn} = ctx do
    opts =
      :attesto_phoenix
      |> Application.fetch_env!(Config)
      |> Keyword.put(:keystore, ObservableKeystore)

    Application.put_env(:attesto_phoenix, ObservableKeystore,
      signing_pem: Keystore.signing_pem(),
      observer: self()
    )

    Application.put_env(:attesto_phoenix, Config, opts)
    config = Config.new(opts)
    ctx = %{ctx | config: config}
    session = create_request(ctx)

    assert_receive :presentation_signing_key_requested
    refute_receive :presentation_signing_key_requested

    response =
      post_response(
        conn,
        config,
        session.id,
        JSON.encode!(valid_vp_token(ctx, "wrong-nonce"))
      )

    assert_invalid_request(response)
    assert_pending(session.id)
    refute_receive :presentation_signing_key_requested
  end

  test "unknown and expired state return the same public error", %{conn: conn} = ctx do
    unknown = post_response(conn, ctx.config, "unknown", JSON.encode!(%{}))
    assert_invalid_request(unknown)

    {:ok, expired} =
      PresentationSession.create(
        Store,
        %{
          audience: @verifier_client_id,
          expected_query_ids: [@query_id],
          issuer_trust: {:issuer_jwks, ctx.issuer_jwk}
        },
        now: ctx.now - 301,
        ttl: 300
      )

    expired_response =
      post_response(
        recycle(conn),
        ctx.config,
        expired.id,
        JSON.encode!(valid_vp_token(ctx, expired.nonce))
      )

    assert_invalid_request(expired_response)
  end

  test "double submit is rejected, and the result read is single-use", %{conn: conn} = ctx do
    session = create_request(ctx)
    encoded = session |> valid_vp_token_for_session(ctx) |> JSON.encode!()

    first = post_response(conn, ctx.config, session.id, encoded)
    assert first.status == 200
    response_code = response_code(first)

    # Replay of the direct-post is rejected while the completed session is still
    # unread (the pending -> completed guard, not merely a missing session).
    second = post_response(recycle(conn), ctx.config, session.id, encoded)
    assert_invalid_request(second)

    # The verified result is readable exactly once: the read consumes the
    # session, so a `response_code` captured from the browser channel cannot be
    # replayed to re-read the presented claims.
    assert :error = Verifier.presentation_result(ctx.config, session.id)
    assert {:ok, _first_result} = Verifier.presentation_result(ctx.config, response_code)
    assert :error = Verifier.presentation_result(ctx.config, response_code)
  end

  test "a forged response code cannot consume the completed result", %{conn: conn} = ctx do
    session = create_request(ctx)
    encoded = session |> valid_vp_token_for_session(ctx) |> JSON.encode!()
    response = post_response(conn, ctx.config, session.id, encoded)
    response_code = response_code(response)
    last = binary_part(response_code, byte_size(response_code) - 1, 1)
    replacement = if last == "A", do: "B", else: "A"
    forged = binary_part(response_code, 0, byte_size(response_code) - 1) <> replacement

    assert :error = Verifier.presentation_result(ctx.config, forged)
    assert {:ok, _result} = Verifier.presentation_result(ctx.config, response_code)
  end

  test "malformed vp_token returns invalid_request without verification details", %{conn: conn} = ctx do
    session = create_request(ctx)
    response = post_response(conn, ctx.config, session.id, "not-json")

    assert_invalid_request(response)
    assert_pending(session.id)
  end

  defp create_request(ctx) do
    assert {:ok, session} =
             Verifier.create_presentation_request(ctx.config, %{
               dcql_query: dcql_query(),
               expected_query_ids: [@query_id],
               issuer_trust: {:issuer_jwks, ctx.issuer_jwk}
             })

    session
  end

  defp dcql_query do
    PresentationRequest.dcql_query(%{
      credentials: [%{id: @query_id, format: "dc+sd-jwt", meta: %{vct_values: ["identity"]}}]
    })
  end

  defp valid_vp_token(ctx, nonce, audience \\ @verifier_client_id) do
    presentation = ctx.vc <> key_binding_jwt(ctx.holder_pem, ctx.vc, nonce, audience, ctx.now)
    %{@query_id => [presentation]}
  end

  defp valid_vp_token_for_session(session, ctx), do: valid_vp_token(ctx, session.nonce)

  defp key_binding_jwt(holder_pem, presentation, nonce, audience, now) do
    JWS.sign_compact(holder_pem, %{"alg" => "ES256", "typ" => "kb+jwt"}, %{
      "nonce" => nonce,
      "aud" => audience,
      "iat" => now,
      "sd_hash" => hash(presentation)
    })
  end

  defp hash(value), do: :crypto.hash(:sha256, value) |> Base.url_encode64(padding: false)

  defp post_response(conn, config, state, vp_token) do
    post_form(conn, Config.presentation_response_path(config), %{
      "state" => state,
      "vp_token" => vp_token
    })
  end

  defp post_json_response(conn, config, state, vp_token) do
    body = JSON.encode!(%{"state" => state, "vp_token" => vp_token})

    conn
    |> put_req_header("content-type", "application/json")
    |> post_form(Config.presentation_response_path(config), body)
  end

  defp post_encrypted_response(conn, config, encrypted_response) do
    post_form(conn, Config.presentation_response_path(config), %{"response" => encrypted_response})
  end

  defp response_code(response) do
    %{"redirect_uri" => redirect_uri} = json_response(response, 200)
    %URI{path: "/presentation/complete", query: query} = URI.parse(redirect_uri)
    %{"response_code" => response_code} = URI.decode_query(query)
    response_code
  end

  defp advertised_encryption_jwk(id, request_jwk) do
    candidates = JWS.verification_candidates(request_jwk)
    assert {:ok, claims} = JWS.verify_strict(stored_request_object(id), candidates, claims_map?: true)
    get_in(claims, ["client_metadata", "jwks", "keys", Access.at(0)])
  end

  # A compact JWE with `alg`/`enc` in the accepted set but a `zip:"DEF"` header.
  # The recipient key is a throwaway - the guard rejects on the header before any
  # kid lookup or decryption, so the session it targets is irrelevant.
  defp zip_bomb_jwe do
    recipient = JOSE.JWK.generate_key({:ec, "P-256"})
    {_kty, recipient_pub} = JOSE.JWK.to_public_map(recipient)
    ephemeral_jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    header = %{"alg" => "ECDH-ES", "enc" => "A128GCM", "zip" => "DEF", "kid" => "irrelevant"}

    {JOSE.JWK.from_map(recipient_pub), ephemeral_jwk}
    |> JOSE.JWE.block_encrypt(:binary.copy(<<0>>, 1024), header)
    |> JOSE.JWE.compact()
    |> elem(1)
  end

  defp encrypt_response(recipient_map, plaintext) do
    ephemeral_jwk = JOSE.JWK.generate_key({:ec, "P-256"})

    # A wallet references the verifier's advertised per-request key by its `kid`
    # in the JWE header; the verifier recovers the matching session (and its
    # ephemeral private key) from that kid.
    header = %{"alg" => "ECDH-ES", "enc" => "A128GCM", "kid" => recipient_map["kid"]}

    {JOSE.JWK.from_map(recipient_map), ephemeral_jwk}
    |> JOSE.JWE.block_encrypt(plaintext, header)
    |> JOSE.JWE.compact()
    |> elem(1)
  end

  defp replace_jwe_segment(jwe, index, replacement) do
    jwe
    |> String.split(".")
    |> List.replace_at(index, replacement)
    |> Enum.join(".")
  end

  defp encode64(bytes), do: Base.url_encode64(bytes, padding: false)

  defp configure_response_mode(config, mode) do
    opts =
      :attesto_phoenix
      |> Application.fetch_env!(Config)
      |> Keyword.put(:presentation_response_mode, mode)

    Application.put_env(:attesto_phoenix, Config, opts)
    %{config | presentation_response_mode: mode}
  end

  defp configure_x509(config, dns) do
    x5c = [X509TestCertificate.der()]

    opts =
      :attesto_phoenix
      |> Application.fetch_env!(Config)
      |> Keyword.put(:verifier_client_id_scheme, "x509_san_dns")
      |> Keyword.put(:verifier_dns, dns)
      |> Keyword.put(:verifier_x5c, x5c)

    Application.put_env(:attesto_phoenix, Config, opts)

    %{
      config
      | verifier_client_id_scheme: "x509_san_dns",
        verifier_dns: dns,
        verifier_x5c: x5c
    }
  end

  defp assert_invalid_request(response) do
    assert response.status == 400
    assert json_response(response, 400) == %{"error" => "invalid_request"}
    assert get_resp_header(response, "cache-control") == ["no-store"]
    assert get_resp_header(response, "pragma") == ["no-cache"]
  end

  defp assert_pending(id) do
    assert {:ok, %{data: data}} = Store.get(id)
    assert data.status == :pending
    refute Map.has_key?(data, :result)
  end

  defp stored_request_object(id) do
    assert {:ok, request_object} = PresentationSession.request_object(Store, id)
    request_object
  end

  defp keypair do
    jwk = JOSE.JWK.generate_key({:ec, "P-256"})
    pem = jwk |> JOSE.JWK.to_pem() |> elem(1)
    {_kty, public} = JOSE.JWK.to_public_map(jwk)
    {pem, public}
  end

  defp public_jwk(pem) do
    {_kty, public} = pem |> JOSE.JWK.from_pem() |> JOSE.JWK.to_public_map()
    public
  end

  # Encode real HTTP bytes so the endpoint's configured reader runs.
  defp post_form(conn, path, params) when is_map(params) do
    conn
    |> put_req_header("content-type", "application/x-www-form-urlencoded")
    |> post(path, URI.encode_query(params))
  end

  defp post_form(conn, path, body), do: post(conn, path, body)
end
