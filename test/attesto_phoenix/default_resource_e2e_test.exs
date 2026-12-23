defmodule AttestoPhoenix.DefaultResourceE2ETest do
  @moduledoc false
  # End-to-end regression for a client that never sends the RFC 8707
  # `resource` parameter (Microsoft Copilot Studio's MCP connector is one),
  # through the real `attesto_routes/1` route table:
  #
  #   1. the client registers dynamically (RFC 7591) as a public client;
  #   2. it sends an authorization request with PKCE and no `resource`;
  #   3. it redeems the code, still with no `resource`, and refreshes;
  #   4. both access tokens are audienced to the MCP resource the host's
  #      `resource_indicators :default_resources_for` chose, not to the
  #      authorization server's `:audience`.
  #
  # Without the callback the same flow yields the `:audience` token that an
  # audience-confined MCP resource server rejects, which is the failure this
  # guards against.

  use ExUnit.Case, async: false

  import Plug.Conn
  import Plug.Test

  alias Attesto.RefreshStore.ETS
  alias AttestoPhoenix.Plug.PutConfig

  @issuer "https://issuer.example"
  @mcp_resource "https://issuer.example/mcp/reports"
  @mcp_scope "mcp:reports"
  @redirect_uri "https://copilot.example/redirect"

  @signing_pem JOSE.JWK.generate_key({:rsa, 2048}) |> JOSE.JWK.to_pem() |> elem(1)

  defmodule Keystore do
    @moduledoc false
    @behaviour Attesto.Keystore

    @impl true
    def signing_pem do
      :attesto_phoenix |> Application.fetch_env!(__MODULE__) |> Keyword.fetch!(:signing_pem)
    end

    @impl true
    def verification_pems, do: [signing_pem()]
  end

  defmodule CodeStore do
    use Attesto.Test.CodeStoreAgent
  end

  defmodule Router do
    @moduledoc false
    use Phoenix.Router

    import AttestoPhoenix.Router

    scope "/" do
      attesto_routes(registration: true)
    end
  end

  defmodule Endpoint do
    @moduledoc false
    use Plug.Builder

    plug :fetch_query

    plug Plug.Parsers,
      parsers: [:urlencoded, :json],
      pass: ["*/*"],
      body_reader: {AttestoPhoenix.DuplicateParameterGuard, :read_body, []},
      json_decoder: JSON

    plug PutConfig
    plug Router

    def fetch_query(conn, _opts), do: Plug.Conn.fetch_query_params(conn)
  end

  defmodule NoRepo do
    @moduledoc false
  end

  # ── Host callbacks: a client store backed by the registration callback ──

  def register_client(attrs) do
    Agent.update(__MODULE__.Clients, &Map.put(&1, attrs["client_id"], attrs))
    {:ok, attrs}
  end

  def load_client(client_id) do
    case Agent.get(__MODULE__.Clients, &Map.get(&1, client_id)) do
      nil -> {:error, :not_found}
      client -> {:ok, client}
    end
  end

  def client_id(client), do: client["client_id"]
  def client_redirect_uris(client), do: client["redirect_uris"]
  def client_public?(client), do: client["token_endpoint_auth_method"] == "none"
  def verify_client_secret(_client, _secret), do: false
  def verify_dummy_client_secret(_secret), do: false
  def load_principal(_subject), do: {:error, :not_found}

  def authenticate_resource_owner(_conn, _request, _opts) do
    {:authenticated, %{subject: "user-42", auth_time: System.system_time(:second)}}
  end

  def consent(_conn, _request, subject), do: {:consented, subject}

  def build_principal(_client, subject, scope) do
    %{kind: "user", sub: "usr_" <> to_string(subject), scopes: List.wrap(scope), claims: %{}}
  end

  def authorize_scope(_client, requested), do: {:ok, requested}

  # The host's choice for a request naming no resource: one MCP endpoint per
  # scope, keyed on the scope the client was granted.
  def default_resources(_client, scope), do: if(@mcp_scope in scope, do: [@mcp_resource], else: [])

  # ── Setup ──

  setup do
    Application.put_env(:attesto_phoenix, Keystore, signing_pem: @signing_pem)
    {:ok, _} = start_supervised(%{id: CodeStore, start: {CodeStore, :start_link, []}})

    {:ok, _} =
      start_supervised(%{
        id: __MODULE__.Clients,
        start: {Agent, :start_link, [fn -> %{} end, [name: __MODULE__.Clients]]}
      })

    case start_supervised(ETS) do
      {:ok, _} -> :ok
      {:error, {:already_started, _}} -> :ok
    end

    Application.put_env(:attesto_phoenix, :otp_app, :attesto_phoenix)

    on_exit(fn ->
      Application.delete_env(:attesto_phoenix, AttestoPhoenix.Config)
      Application.delete_env(:attesto_phoenix, Keystore)
      Application.delete_env(:attesto_phoenix, :otp_app)
    end)

    :ok
  end

  defp put_server_config(resource_indicators) do
    Application.put_env(:attesto_phoenix, AttestoPhoenix.Config,
      issuer: @issuer,
      audience: @issuer,
      keystore: Keystore,
      repo: NoRepo,
      require_https: false,
      openid_provider: false,
      registration_enabled: true,
      consent: fn _conn, _request, subject -> {:consented, subject} end,
      register_client: &__MODULE__.register_client/1,
      load_client: &__MODULE__.load_client/1,
      verify_dummy_client_secret: fn _secret -> false end,
      verify_client_secret: &__MODULE__.verify_client_secret/2,
      load_principal: &__MODULE__.load_principal/1,
      client_id: &__MODULE__.client_id/1,
      client_redirect_uris: &__MODULE__.client_redirect_uris/1,
      client_public?: &__MODULE__.client_public?/1,
      authenticate_resource_owner: &__MODULE__.authenticate_resource_owner/3,
      consent: &__MODULE__.consent/3,
      build_principal: &__MODULE__.build_principal/3,
      authorize_scope: &__MODULE__.authorize_scope/2,
      principal_kinds: [Attesto.PrincipalKind.new("user", "usr_")],
      code_store: CodeStore,
      refresh_store: ETS,
      issue_refresh_token?: fn _client, _scope -> true end,
      authorization_code_ttl: 60,
      scopes_supported: [@mcp_scope],
      resource_indicators: resource_indicators
    )
  end

  # ── Driver: the client's side of the flow, none of it naming a resource ──

  defp request(conn), do: Endpoint.call(conn, Endpoint.init([]))

  defp register! do
    metadata = %{
      "redirect_uris" => [@redirect_uri],
      "token_endpoint_auth_method" => "none",
      "grant_types" => ["authorization_code", "refresh_token"],
      "response_types" => ["code"],
      "scope" => @mcp_scope
    }

    conn =
      :post
      |> conn("/oauth/register", JSON.encode!(metadata))
      |> put_req_header("content-type", "application/json")
      |> request()

    assert conn.status == 201, conn.resp_body
    JSON.decode!(conn.resp_body)["client_id"]
  end

  defp authorize!(client_id, verifier) do
    challenge = Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false)

    query =
      URI.encode_query(%{
        "response_type" => "code",
        "client_id" => client_id,
        "redirect_uri" => @redirect_uri,
        "scope" => @mcp_scope,
        "state" => "copilot-state",
        "code_challenge" => challenge,
        "code_challenge_method" => "S256"
      })

    conn = request(conn(:get, "/oauth/authorize?" <> query))

    assert conn.status == 302, conn.resp_body
    [location] = get_resp_header(conn, "location")
    assert String.starts_with?(location, @redirect_uri <> "?")
    params = URI.decode_query(URI.parse(location).query)
    assert params["state"] == "copilot-state"
    Map.fetch!(params, "code")
  end

  defp token!(params) do
    conn =
      :post
      |> conn("/oauth/token", URI.encode_query(params))
      |> put_req_header("content-type", "application/x-www-form-urlencoded")
      |> request()

    assert conn.status == 200, conn.resp_body
    JSON.decode!(conn.resp_body)
  end

  defp run_flow do
    client_id = register!()
    verifier = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)
    code = authorize!(client_id, verifier)

    tokens =
      token!(%{
        "grant_type" => "authorization_code",
        "code" => code,
        "redirect_uri" => @redirect_uri,
        "client_id" => client_id,
        "code_verifier" => verifier
      })

    refreshed =
      token!(%{"grant_type" => "refresh_token", "refresh_token" => tokens["refresh_token"], "client_id" => client_id})

    {code, tokens, refreshed}
  end

  defp aud(access_token), do: JOSE.JWT.peek_payload(access_token).fields["aud"]

  # ── Tests ──

  test "a registered client that never sends resource gets tokens audienced to the default MCP resource" do
    put_server_config(allowed_resources: [@mcp_resource], default_resources_for: &__MODULE__.default_resources/2)

    {code, tokens, refreshed} = run_flow()

    assert CodeStore.peek(code).data.resource == [@mcp_resource]
    assert aud(tokens["access_token"]) == @mcp_resource
    assert aud(refreshed["access_token"]) == @mcp_resource
  end

  test "without the callback the same flow is audienced to the authorization server" do
    put_server_config(allowed_resources: [@mcp_resource])

    {code, tokens, refreshed} = run_flow()

    assert CodeStore.peek(code).data.resource == []
    assert aud(tokens["access_token"]) == @issuer
    assert aud(refreshed["access_token"]) == @issuer
  end
end
