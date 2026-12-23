defmodule AttestoPhoenix.Controller.UserinfoControllerTest do
  @moduledoc """
  Tests for the OpenID Connect UserInfo endpoint (OpenID Connect Core §5.3).

  These exercise the controller-owned framing: reuse of the engine verify path
  (`Attesto.Plug.Authenticate`) for Bearer authentication, the `openid`-scope
  requirement (OpenID Connect Core §5.3.1 / RFC 6750 §3.1), scope-gated claim
  release (OpenID Connect Core §5.4), the always-present `sub` (OpenID Connect
  Core §5.3.2), and GET/POST acceptance (OpenID Connect Core §5.3.1).

  Tokens are minted with the real `Attesto.Token` so the verify path runs end
  to end; host policy is a real `%AttestoPhoenix.Config{}` resolved from the
  application environment, exactly as a deployment supplies it.
  """
  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test, only: []

  alias Attesto.DPoP.ReplayCache
  alias Attesto.Test.DPoP
  alias Attesto.Token
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.UserinfoController

  @endpoint_path "/oauth/userinfo"
  @issuer "https://issuer.example"
  # The subject must begin with the `:user` principal kind's `sub_prefix`
  # (`"ou_"`), or `Attesto.Token.mint/3` rejects it with `:invalid_sub`.
  @subject "ou_user-123"

  # A throwaway RSA keypair for this module, stashed in the application env so
  # the inline keystore reads it without committed key material.
  @signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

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

  defmodule RevokedTokenStore do
    @moduledoc false
    use Attesto.Test.CodeStoreDelegates

    @impl true

    def access_token_revoked?(jti), do: jti == Process.get(:attesto_phoenix_revoked_jti)
  end

  defmodule TransportCallbacks do
    @moduledoc false

    import Plug.Conn

    def no_store(conn), do: put_resp_header(conn, "x-mfa-no-store", "pair")

    def www_authenticate(conn, challenge, marker) do
      conn
      |> put_resp_header("www-authenticate", challenge)
      |> put_resp_header("x-mfa-www-authenticate", marker)
    end

    def send_error(conn, 403, %{"error" => "insufficient_scope"} = body, marker) do
      conn
      |> put_resp_header("x-mfa-send-error", marker)
      |> send_resp(403, JSON.encode!(Map.put(body, "transport", marker)))
      |> halt()
    end
  end

  # One principal kind so `Attesto.Token.mint/3` has a kind to issue under.
  @user_kind Attesto.PrincipalKind.new("user", "ou_", required_claims: [{"client_id", :non_empty_string}])

  # The host's claim source. Returns a full profile/email/address/phone claim
  # set keyed by string claim name; the controller shapes it against the
  # granted scopes (OpenID Connect Core §5.4).
  @host_claims %{
    "name" => "Ada Lovelace",
    "given_name" => "Ada",
    "family_name" => "Lovelace",
    "preferred_username" => "ada",
    "email" => "ada@example.com",
    "email_verified" => true,
    "address" => %{"locality" => "London", "country" => "GB"},
    "phone_number" => "+15551234567",
    "phone_number_verified" => false,
    # A value with no authorizing scope: never released.
    "unscoped_secret" => "nope"
  }

  setup do
    Application.put_env(:attesto_phoenix, __MODULE__.Keystore, signing_pem: @signing_pem)
    on_exit(fn -> Application.delete_env(:attesto_phoenix, __MODULE__.Keystore) end)

    base = [
      issuer: @issuer,
      audience: @issuer,
      keystore: __MODULE__.Keystore,
      repo: __MODULE__.Repo,
      load_client: fn _ -> {:error, :not_found} end,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: fn _, _ -> false end,
      load_principal: fn _ -> {:error, :not_found} end,
      principal_kinds: [@user_kind],
      openid_provider: true,
      # The endpoint is exercised over plain Plug.Test conns; the verify path
      # would otherwise refuse a non-HTTPS request.
      require_https: false,
      # The host's UserInfo claim source (OpenID Connect Core §5.3).
      build_userinfo_claims: fn subject, _scopes, _requested ->
        Map.put(@host_claims, "host_saw_subject", subject)
      end
    ]

    put_config(base)
    :ok
  end

  describe "authentication (OpenID Connect Core §5.3 / RFC 6750)" do
    test "returns 401 with a Bearer challenge when no token is presented" do
      conn = get_userinfo(nil)

      assert conn.status == 401
      assert ["Bearer" <> _] = get_resp_header(conn, "www-authenticate")
      assert body(conn)["error"] == "invalid_token"
    end

    test "returns 401 for a malformed token" do
      conn = get_userinfo("not-a-jwt")

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_token"
    end

    test "refuses a valid token over HTTP when HTTPS is required" do
      metadata_url = "https://api.example/.well-known/oauth-protected-resource/userinfo"

      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:require_https, true)
      |> Keyword.put(:resource_metadata_resolver, fn _conn -> metadata_url end)
      |> put_config()

      conn = get_userinfo(mint(scope: "openid profile"))

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_token"
      assert [challenge = "Bearer " <> _] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(error_description="TLS required")
      assert challenge =~ ~s(resource_metadata="#{metadata_url}")
    end

    test "the 401 challenge carries the RFC 9728 resource_metadata pointer when configured" do
      metadata_url = "https://api.example/.well-known/oauth-protected-resource"

      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:resource_metadata, metadata_url)
      |> put_config()

      conn = get_userinfo("not-a-jwt")

      assert conn.status == 401
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(resource_metadata="#{metadata_url}")
    end

    test "the request-aware metadata resolver overrides or deliberately omits the static pointer" do
      static = "https://api.example/.well-known/oauth-protected-resource"
      selected = "https://api.example/.well-known/oauth-protected-resource/userinfo"

      config =
        :attesto_phoenix
        |> Application.fetch_env!(AttestoPhoenix.Config)
        |> Keyword.put(:resource_metadata, static)
        |> Keyword.put(:resource_metadata_resolver, fn conn ->
          if conn.request_path == @endpoint_path, do: selected
        end)

      put_config(config)

      conn = get_userinfo("not-a-jwt")

      assert conn.status == 401
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(resource_metadata="#{selected}")
      refute challenge =~ ~s(resource_metadata="#{static}")

      config
      |> Keyword.put(:resource_metadata_resolver, fn _conn -> nil end)
      |> put_config()

      conn = get_userinfo("not-a-jwt")

      assert conn.status == 401
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      refute challenge =~ "resource_metadata"
    end

    test "returns 401 when a previously issued access token has been revoked" do
      metadata_url = "https://api.example/.well-known/oauth-protected-resource/userinfo"

      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:code_store, __MODULE__.RevokedTokenStore)
      |> Keyword.put(:resource_metadata_resolver, fn _conn -> metadata_url end)
      |> put_config()

      token = mint(scope: "openid")
      Process.put(:attesto_phoenix_revoked_jti, peek_claims(token)["jti"])

      conn = get_userinfo(token)

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_token"
      assert [challenge = "Bearer " <> _] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(resource_metadata="#{metadata_url}")
    end

    test "configured error transport hooks cover verification, TLS, revocation, and scope failures" do
      base = Application.fetch_env!(:attesto_phoenix, AttestoPhoenix.Config)
      openid_token = mint(scope: "openid")
      insufficient_token = mint(scope: "profile")
      Process.put(:attesto_phoenix_revoked_jti, peek_claims(openid_token)["jti"])
      on_exit(fn -> Process.delete(:attesto_phoenix_revoked_jti) end)

      send_error = fn conn, status, error_body ->
        conn
        |> put_resp_header("x-host-send-error", "true")
        |> send_resp(status, JSON.encode!(%{"host_error" => error_body}))
        |> halt()
      end

      www_authenticate = fn conn, challenge ->
        conn
        |> put_resp_header("www-authenticate", challenge)
        |> put_resp_header("x-host-www-authenticate", "true")
      end

      no_store = fn conn -> put_resp_header(conn, "x-host-no-store", "true") end

      hooks = [send_error: send_error, www_authenticate: www_authenticate, no_store: no_store]

      cases = [
        {:verification, hooks, nil},
        {:tls, Keyword.put(hooks, :require_https, true), openid_token},
        {:revocation, Keyword.put(hooks, :code_store, __MODULE__.RevokedTokenStore), openid_token},
        {:scope, hooks, insufficient_token}
      ]

      for {failure, overrides, token} <- cases do
        put_config(Keyword.merge(base, overrides))
        response = get_userinfo(token)

        assert response.status in [401, 403], "unexpected status for #{failure} failure"
        assert get_resp_header(response, "x-host-send-error") == ["true"]
        assert get_resp_header(response, "x-host-www-authenticate") == ["true"]
        assert get_resp_header(response, "x-host-no-store") == ["true"]
        assert body(response)["host_error"]["error"] in ["invalid_token", "insufficient_scope"]
      end
    end
  end

  describe "scope requirement (OpenID Connect Core §5.3.1 / RFC 6750 §3.1)" do
    test "returns 403 insufficient_scope when the token lacks openid" do
      metadata_url = "https://api.example/.well-known/oauth-protected-resource/userinfo"

      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:resource_metadata_resolver, fn _conn -> metadata_url end)
      |> put_config()

      token = mint(scope: "profile email")
      conn = get_userinfo(token)

      assert conn.status == 403
      assert body(conn)["error"] == "insufficient_scope"

      assert body(conn)["error_description"] ==
               "The UserInfo endpoint requires the openid scope."

      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ "Bearer"

      assert challenge =~
               ~s(error_description="The UserInfo endpoint requires the openid scope.")

      assert challenge =~ ~s(scope="openid")
      assert challenge =~ ~s(resource_metadata="#{metadata_url}")
    end

    test "invokes pair and MFA-with-extra transport hooks on insufficient_scope" do
      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.merge(
        no_store: {__MODULE__.TransportCallbacks, :no_store},
        www_authenticate: {__MODULE__.TransportCallbacks, :www_authenticate, ["extra-last"]},
        send_error: {__MODULE__.TransportCallbacks, :send_error, ["extra-last"]}
      )
      |> put_config()

      conn = get_userinfo(mint(scope: "profile"))

      assert conn.status == 403
      assert get_resp_header(conn, "x-mfa-no-store") == ["pair"]
      assert get_resp_header(conn, "x-mfa-www-authenticate") == ["extra-last"]
      assert get_resp_header(conn, "x-mfa-send-error") == ["extra-last"]
      assert body(conn)["error"] == "insufficient_scope"
      assert body(conn)["transport"] == "extra-last"

      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s(error="insufficient_scope")
      assert challenge =~ ~s(scope="openid")
    end
  end

  describe "host claim release (:userinfo_scope_claims / :userinfo_always_claims)" do
    defp merge_config(overrides) do
      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.merge(overrides)
      |> put_config()
    end

    test "adds claim names to a standard scope without removing its own" do
      merge_config(userinfo_scope_claims: %{"profile" => ["unscoped_secret"]})

      claims = body(get_userinfo(mint(scope: "openid profile")))
      assert claims["unscoped_secret"] == "nope"
      assert claims["name"] == "Ada Lovelace"

      refute Map.has_key?(body(get_userinfo(mint(scope: "openid email"))), "unscoped_secret")
    end

    test "gives a host-defined scope its own claim set" do
      merge_config(userinfo_scope_claims: %{"staff" => ["unscoped_secret"]})

      assert body(get_userinfo(mint(scope: "openid staff"))) ==
               %{"sub" => @subject, "unscoped_secret" => "nope"}
    end

    test "releases always-claims for every openid token and no other" do
      merge_config(userinfo_always_claims: ["preferred_username"])

      assert body(get_userinfo(mint(scope: "openid"))) ==
               %{"sub" => @subject, "preferred_username" => "ada"}

      assert get_userinfo(mint(scope: "profile")).status == 403
    end

    test "a claim source refusal answers the invalid_token challenge" do
      metadata_url = "https://api.example/.well-known/oauth-protected-resource/userinfo"

      merge_config(
        resource_metadata: metadata_url,
        build_userinfo_claims: fn _subject, _scopes, _requested -> {:error, :invalid_token} end
      )

      conn = get_userinfo(mint(scope: "openid profile"))

      assert conn.status == 401
      assert body(conn)["error"] == "invalid_token"
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ "Bearer"
      assert challenge =~ ~s(error="invalid_token")
      assert challenge =~ ~s(resource_metadata="#{metadata_url}")
      assert get_resp_header(conn, "cache-control") == ["no-store"]
    end
  end

  describe "signed responses (OpenID Connect Core §5.3.2)" do
    defp signed_config(alg, extra \\ []) do
      merge_config(
        [
          load_client: fn id -> {:ok, %{id: id}} end,
          client_userinfo_signed_response_alg: fn _client -> alg end
        ] ++ extra
      )
    end

    test "a client that registered the server's algorithm gets application/jwt with iss and aud" do
      signed_config(Token.signing_alg())
      token = mint(scope: "openid email")

      conn = get_userinfo(token)

      assert conn.status == 200
      assert [content_type] = get_resp_header(conn, "content-type")
      assert content_type =~ "application/jwt"
      assert get_resp_header(conn, "cache-control") == ["no-store"]

      assert {true, %JOSE.JWT{fields: claims}, %JOSE.JWS{}} =
               JOSE.JWT.verify_strict(Attesto.Key.jwk(@signing_pem), [Token.signing_alg()], conn.resp_body)

      assert claims["iss"] == @issuer
      assert claims["aud"] == peek_claims(token)["client_id"]
      assert claims["sub"] == @subject
      assert claims["email"] == "ada@example.com"
      refute Map.has_key?(claims, "name")
    end

    test "a client with no registered algorithm keeps JSON" do
      signed_config(nil)

      conn = get_userinfo(mint(scope: "openid"))
      assert conn.status == 200
      assert body(conn) == %{"sub" => @subject}
    end

    test "a client that registered another algorithm is not sent unsigned claims" do
      for alg <- ["none", "HS256"] do
        signed_config(alg)

        conn = get_userinfo(mint(scope: "openid email"))
        assert conn.status == 500
        assert body(conn) == %{"error" => "server_error"}
      end
    end

    test "a token whose client can no longer be loaded is refused" do
      signed_config(Token.signing_alg(), load_client: fn _id -> {:error, :not_found} end)

      conn = get_userinfo(mint(scope: "openid"))
      assert conn.status == 401
      assert body(conn)["error"] == "invalid_token"
    end
  end

  describe "claims (OpenID Connect Core §5.3.2 / §5.4)" do
    test "returns only sub for a bare openid token" do
      token = mint(scope: "openid")
      conn = get_userinfo(token)

      assert conn.status == 200
      assert body(conn) == %{"sub" => @subject}
    end

    test "always includes sub set to the verified token subject" do
      token = mint(scope: "openid profile")
      claims = body(get_userinfo(token))

      # sub is the verified token subject, not a host-supplied value.
      assert claims["sub"] == @subject
    end

    test "releases the profile claim set for the profile scope" do
      token = mint(scope: "openid profile")
      claims = body(get_userinfo(token))

      assert claims["name"] == "Ada Lovelace"
      assert claims["given_name"] == "Ada"
      assert claims["preferred_username"] == "ada"
      # Not authorized by profile.
      refute Map.has_key?(claims, "email")
      refute Map.has_key?(claims, "address")
    end

    test "releases email and email_verified for the email scope" do
      token = mint(scope: "openid email")
      claims = body(get_userinfo(token))

      assert claims["email"] == "ada@example.com"
      assert claims["email_verified"] == true
      refute Map.has_key?(claims, "name")
    end

    test "releases address and phone claims for their scopes" do
      token = mint(scope: "openid address phone")
      claims = body(get_userinfo(token))

      assert claims["address"] == %{"locality" => "London", "country" => "GB"}
      assert claims["phone_number"] == "+15551234567"
      assert claims["phone_number_verified"] == false
    end

    test "refuses UserInfo when the access token uses tabs or newlines as scope delimiters" do
      token =
        [scope: "openid profile email"]
        |> mint()
        |> replace_scope_claim("openid\tprofile\nemail")

      conn = get_userinfo(token)
      assert conn.status == 403

      assert body(conn) == %{
               "error" => "insufficient_scope",
               "error_description" => "The UserInfo endpoint requires the openid scope."
             }
    end

    test "never releases a claim with no authorizing scope" do
      token = mint(scope: "openid profile email address phone")
      claims = body(get_userinfo(token))

      refute Map.has_key?(claims, "unscoped_secret")
      refute Map.has_key?(claims, "host_saw_subject")
    end

    test "marks the response no-store (RFC 7234 §5.2)" do
      token = mint(scope: "openid")
      conn = get_userinfo(token)

      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert get_resp_header(conn, "pragma") == ["no-cache"]
    end
  end

  describe "claims parameter not supported (OpenID Connect Discovery §3)" do
    test "a claims object on the token releases nothing beyond scope by default" do
      token =
        mint(
          scope: "openid",
          request_claims: %{
            "userinfo" => %{"email" => nil, "phone_number" => nil, "unscoped_secret" => nil}
          }
        )

      claims = body(get_userinfo(token))

      assert claims == %{"sub" => @subject}
    end

    test "the host callback receives no requested claims by default" do
      test_pid = self()

      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:build_userinfo_claims, fn _subject, _scopes, requested ->
        send(test_pid, {:requested_claims, requested})
        @host_claims
      end)
      |> put_config()

      token = mint(scope: "openid email", request_claims: %{"userinfo" => %{"phone_number" => nil}})
      claims = body(get_userinfo(token))

      assert_received {:requested_claims, requested}
      assert requested == %{}
      assert claims == %{"sub" => @subject, "email" => "ada@example.com", "email_verified" => true}
    end
  end

  describe "individually requested claims (OpenID Connect Core §5.5)" do
    setup do
      :attesto_phoenix
      |> Application.fetch_env!(AttestoPhoenix.Config)
      |> Keyword.put(:claims_parameter_supported, true)
      |> put_config()
    end

    test "releases a claim named by the claims parameter's userinfo member" do
      # The `email` claim is requested individually even though the `email`
      # scope is not granted; OIDC Core §5.5 says it is returned anyway.
      token = mint(scope: "openid", request_claims: %{"userinfo" => %{"email" => nil}})
      claims = body(get_userinfo(token))

      assert claims["email"] == "ada@example.com"
      # email_verified was NOT individually requested and email scope is absent.
      refute Map.has_key?(claims, "email_verified")
    end

    test "individually requested claims add to, not replace, scope-gated claims" do
      token =
        mint(
          scope: "openid profile",
          request_claims: %{"userinfo" => %{"phone_number" => nil}}
        )

      claims = body(get_userinfo(token))

      # Scope-implied profile claim plus the individually requested phone_number.
      assert claims["name"] == "Ada Lovelace"
      assert claims["phone_number"] == "+15551234567"
    end

    test "omits an individually requested claim the host source does not supply" do
      token =
        mint(scope: "openid", request_claims: %{"userinfo" => %{"does_not_exist" => nil}})

      claims = body(get_userinfo(token))

      # A UserInfo response need not contain every requested claim (OIDC §5.5).
      assert claims == %{"sub" => @subject}
    end

    test "a malformed claims parameter releases nothing beyond scope" do
      token = mint(scope: "openid", request_claims: %{"userinfo" => "not-an-object"})
      claims = body(get_userinfo(token))

      assert claims == %{"sub" => @subject}
    end
  end

  describe "HTTP method (OpenID Connect Core §5.3.1)" do
    test "accepts POST as well as GET" do
      token = mint(scope: "openid profile")

      conn =
        :post
        |> conn(@endpoint_path, %{})
        |> put_req_header("authorization", "Bearer " <> token)
        |> UserinfoController.userinfo(%{})

      assert conn.status == 200
      assert body(conn)["sub"] == @subject
      assert body(conn)["name"] == "Ada Lovelace"
    end

    test "accepts an RFC 6750 form-body token only when advertised by config" do
      base = Application.fetch_env!(:attesto_phoenix, AttestoPhoenix.Config)
      put_config(Keyword.put(base, :bearer_methods_supported, ["header", "body"]))

      conn =
        :post
        |> conn(@endpoint_path, %{"access_token" => mint(scope: "openid")})
        |> put_req_header("content-type", "application/x-www-form-urlencoded")
        |> UserinfoController.userinfo(%{})

      assert conn.status == 200
      assert body(conn)["sub"] == @subject
    end
  end

  describe "DPoP configured endpoint pin" do
    test "compares DPoP htu against the configured UserInfo endpoint URL rather than the Host header" do
      start_supervised!({ReplayCache, single_node?: true})
      key = DPoP.generate_key()
      {_, public} = key |> JOSE.JWK.to_public() |> JOSE.JWK.to_map()
      jkt = Attesto.DPoP.compute_jkt(public)

      base = Application.fetch_env!(:attesto_phoenix, Config)
      put_config(Keyword.put(base, :dpop_enabled, true))
      token = mint(scope: "openid", dpop_jkt: jkt)

      forged_proof = DPoP.proof(key, "GET", "https://evil.example/oauth/userinfo", access_token: token)

      refused =
        :get
        |> Plug.Test.conn("https://evil.example/oauth/userinfo")
        |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
        |> put_req_header("authorization", "DPoP " <> token)
        |> put_req_header("dpop", forged_proof)
        |> UserinfoController.userinfo(%{})

      assert refused.status == 401
      assert body(refused)["error"] == "invalid_dpop_proof"

      valid_proof = DPoP.proof(key, "GET", @issuer <> @endpoint_path, access_token: token)

      accepted =
        :get
        |> Plug.Test.conn("http://internal.local:4000/oauth/userinfo")
        |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
        |> put_req_header("authorization", "DPoP " <> token)
        |> put_req_header("dpop", valid_proof)
        |> UserinfoController.userinfo(%{})

      assert accepted.status == 200
      assert body(accepted)["sub"] == @subject
    end
  end

  # ── helpers ──────────────────────────────────────────────────────────────

  # Mint a signed access token carrying the given scope, the subject, and the
  # `client_id` the principal kind requires.
  defp mint(opts) do
    scope = Keyword.fetch!(opts, :scope)

    config =
      Attesto.Config.new(
        issuer: @issuer,
        audience: @issuer,
        keystore: __MODULE__.Keystore,
        principal_kinds: [@user_kind]
      )

    # `Attesto.Token.mint/3` reads the principal with atom keys: `:kind` names
    # the principal kind, `:sub` is the subject (which must start with the
    # kind's `sub_prefix`), `:scopes` is the list of granted scope tokens
    # (joined into the space-delimited `scope` claim), and `:claims` the extra
    # per-kind claims (here the kind's required `client_id`, plus an optional
    # OIDC `claims` request object recorded on the access token at issuance,
    # OpenID Connect Core §5.5).
    extra_claims =
      case Keyword.get(opts, :request_claims) do
        nil -> %{}
        request_claims -> %{"claims" => request_claims}
      end

    principal = %{
      kind: "user",
      sub: @subject,
      scopes: String.split(scope, " ", trim: true),
      claims: Map.put(extra_claims, "client_id", "test-client")
    }

    {:ok, %{access_token: token}} = Token.mint(config, principal, Keyword.take(opts, [:dpop_jkt]))
    token
  end

  defp get_userinfo(token) do
    :get
    |> conn(@endpoint_path)
    |> maybe_authorization(token)
    |> UserinfoController.userinfo(%{})
  end

  defp conn(method, path), do: conn(method, path, %{})

  defp conn(method, path, params) do
    Plug.Test.conn(method, path, params)
    |> put_private(:attesto_phoenix_config, Config.new(Application.fetch_env!(:attesto_phoenix, Config)))
  end

  defp peek_claims(token) do
    config =
      Attesto.Config.new(
        issuer: @issuer,
        audience: @issuer,
        keystore: __MODULE__.Keystore,
        principal_kinds: [@user_kind]
      )

    {:ok, claims} = Token.peek_signed_claims(config, token)
    claims
  end

  defp replace_scope_claim(token, scope) do
    claims = token |> peek_claims() |> Map.put("scope", scope)

    Attesto.JWS.sign_compact(
      @signing_pem,
      %{"alg" => Token.signing_alg(), "kid" => Attesto.Key.kid(@signing_pem), "typ" => "at+jwt"},
      claims
    )
  end

  defp maybe_authorization(conn, nil), do: conn

  defp maybe_authorization(conn, token), do: put_req_header(conn, "authorization", "Bearer " <> token)

  defp put_config(opts) do
    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)
    Application.put_env(:attesto_phoenix, AttestoPhoenix.Config, opts)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, AttestoPhoenix.Config)
      Application.delete_env(:attesto_phoenix, :otp_app)
    end)
  end

  defp body(conn), do: JSON.decode!(conn.resp_body)
end
