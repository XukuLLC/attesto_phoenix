defmodule AttestoPhoenix.Controller.CredentialIssuerMetadataControllerTest do
  @moduledoc false
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.CredentialIssuerMetadataController
  alias AttestoPhoenix.Plug.PutConfig

  @issuer "https://issuer.example"
  @metadata_path "/.well-known/openid-credential-issuer"
  @oauth_prefix "/oauth"
  @credential_configurations %{
    "UniversityDegreeCredential" => %{
      format: "dc+sd-jwt",
      vct: "https://credentials.example/UniversityDegreeCredential"
    }
  }

  defmodule StubKeystore do
    @moduledoc false

    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  defmodule EncKeystore do
    @moduledoc false

    @behaviour Attesto.Keystore

    @pem JOSE.JWK.generate_key({:ec, "P-256"}) |> JOSE.JWK.to_pem() |> elem(1)

    @impl true
    def signing_pem, do: @pem

    @impl true
    def verification_pems, do: [@pem]
  end

  defmodule CredentialRouter do
    @moduledoc false
    use Phoenix.Router
    use AttestoPhoenix.Router

    pipeline :attesto_phoenix_config do
      plug PutConfig, otp_app: :attesto_phoenix
    end

    scope "/" do
      attesto_routes(pipeline: :attesto_phoenix_config, credential_issuance: true)
    end
  end

  setup do
    put_config(
      issuer: @issuer,
      audience: @issuer,
      keystore: StubKeystore,
      repo: __MODULE__.Repo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _, _ -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      principal_kinds: [Attesto.PrincipalKind.new("user", "usr_")],
      credential_configurations_supported: @credential_configurations
    )

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, Config)
      Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    :ok
  end

  test "serves metadata at the root well-known path with absolute endpoints" do
    response = CredentialRouter.call(conn(:get, @metadata_path), [])
    body = JSON.decode!(response.resp_body)
    credential_tail = Config.credential_tail()
    nonce_tail = Config.nonce_tail()

    assert response.status == 200
    assert body["credential_issuer"] == @issuer
    assert body["credential_endpoint"] == @issuer <> @oauth_prefix <> credential_tail
    assert body["nonce_endpoint"] == @issuer <> @oauth_prefix <> nonce_tail

    assert body["credential_configurations_supported"] == %{
             "UniversityDegreeCredential" => %{
               "format" => "dc+sd-jwt",
               "vct" => "https://credentials.example/UniversityDegreeCredential"
             }
           }

    assert get_resp_header(response, "cache-control") == ["public, max-age=3600"]
    assert get_resp_header(response, "vary") == ["Accept"]
  end

  test "negotiates signed metadata by an exact positive-quality media range" do
    signed =
      conn(:get, @metadata_path)
      |> put_req_header("accept", "text/plain, application/jwt;q=0.5")
      |> CredentialRouter.call([])

    assert signed.status == 200
    assert get_resp_header(signed, "content-type") == ["application/jwt; charset=utf-8"]
    assert get_resp_header(signed, "vary") == ["Accept"]
    assert length(String.split(signed.resp_body, ".")) == 3

    for accept <- ["application/jwt;q=0", "application/jwtish", "application/jwt;q=bogus", ";"] do
      response =
        conn(:get, @metadata_path) |> put_req_header("accept", accept) |> CredentialRouter.call([])

      assert response.status == 200
      assert get_resp_header(response, "content-type") |> List.first() =~ "application/json"
    end
  end

  test "derives wallet endpoint URLs from a custom OAuth path prefix" do
    config = Application.fetch_env!(:attesto_phoenix, Config)

    config =
      config
      |> Keyword.put(:oauth_path_prefix, "/wallet/oauth")
      |> Keyword.put(:build_deferred_credential, fn _subject, _transaction_id -> {:error, :issuance_pending} end)

    put_config(config)

    response =
      conn(:get, @metadata_path)
      |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
      |> CredentialIssuerMetadataController.show(%{})

    body = JSON.decode!(response.resp_body)

    assert body["credential_endpoint"] == @issuer <> "/wallet/oauth/credential"
    assert body["nonce_endpoint"] == @issuer <> "/wallet/oauth/nonce"
    assert body["deferred_credential_endpoint"] == @issuer <> "/wallet/oauth/deferred_credential"
  end

  test "advertises both credential_request_encryption and credential_response_encryption when configured" do
    config =
      Application.fetch_env!(:attesto_phoenix, Config)
      |> Keyword.put(:credential_encryption_keystore, __MODULE__.EncKeystore)
      |> Keyword.put(:credential_encryption_required, true)

    put_config(config)

    response =
      conn(:get, @metadata_path)
      |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
      |> CredentialIssuerMetadataController.show(%{})

    assert response.status == 200
    body = JSON.decode!(response.resp_body)

    assert %{"keys" => [key]} = body["credential_request_encryption"]["jwks"]
    assert key["alg"] == "ECDH-ES"
    assert key["use"] == "enc"
    assert is_binary(key["kid"]) and key["kid"] != ""
    assert body["credential_request_encryption"]["enc_values_supported"] == ["A256GCM", "A128GCM"]
    assert body["credential_request_encryption"]["encryption_required"] == true

    assert body["credential_response_encryption"] == %{
             "alg_values_supported" => ["ECDH-ES"],
             "enc_values_supported" => ["A256GCM", "A128GCM"],
             "zip_values_supported" => ["DEF"],
             "encryption_required" => true
           }

    assert_raise ArgumentError, ~r/credential_encryption_keystore must be configured/, fn ->
      Application.fetch_env!(:attesto_phoenix, Config)
      |> Keyword.delete(:credential_encryption_keystore)
      |> Keyword.put(:credential_encryption_required, true)
      |> Config.new()
    end

    assert_raise ArgumentError, ~r/EC P-256/, fn ->
      Application.fetch_env!(:attesto_phoenix, Config)
      |> Keyword.put(:credential_encryption_keystore, __MODULE__.StubKeystore)
      |> Config.new()
    end
  end

  defp put_config(opts) do
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)
    Application.put_env(:attesto_phoenix, Config, opts)
  end
end
