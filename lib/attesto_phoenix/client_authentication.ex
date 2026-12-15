defmodule AttestoPhoenix.ClientAuthentication do
  @moduledoc """
  OAuth 2.0 client authentication (RFC 6749 §2.3), as conn-free core.

  This is the single place that turns the request's `Authorization` header and
  body parameters into either an authenticated client or an
  `AttestoPhoenix.OAuthError`. It is shared by the token endpoint
  (RFC 6749 §3.2) and the Pushed Authorization Request endpoint (RFC 9126):
  both authenticate the client identically; only the policy around the
  secretless/public path and the event/wire rendering differ, and those are
  the caller's concern.

  ## Methods

  Accepts HTTP Basic credentials (RFC 6749 §2.3.1, RFC 7617), request-body
  credentials (RFC 6749 §2.3.1), `private_key_jwt` assertions (RFC 7523 / OIDC
  Core §9), RFC 8705 `tls_client_auth` and `self_signed_tls_client_auth`, and
  Client Attestation JWT + PoP header pairs. Presenting more than one
  client-authentication method is rejected (RFC 6749 §2.3).

  Each client must also use its registered method. The trusted
  `:client_auth_method` / `ClientStore.client_auth_method/1` callback supplies
  that registration for opaque host clients. Basic and post are distinct
  methods; a valid old secret cannot replace a registered assertion,
  certificate, or attestation. A server-wide method allowlist does not establish
  a client's registration, even if only one method is enabled. Confidential
  clients without the callback fail closed. Explicitly classified public
  clients may retain the `none` path, and CIMD clients use their validated
  document's method. The registered-method check applies to every endpoint,
  including revocation, before verifying credentials or consuming replay state.

  A presented client certificate is not inherently a second authentication
  method: RFC 8705 certificate-bound tokens use it independently as
  proof-of-possession. Explicit Basic, post-body, JWT, or attestation
  credentials therefore retain their normal classification while the token
  service consumes the certificate separately as a sender constraint. With no
  other credential, the registered mTLS method authenticates the client; a
  public client may instead remain on the `none` path and use the certificate
  only for binding.

  ## Native apps (RFC 8252 §8.4)

  A client the host marks native (`:client_native?`) may authenticate with
  `none` or with `attest_jwt_client_auth`, whose Wallet Provider attestation and
  per-instance key prove possession without relying on an app-wide secret. A
  native app cannot keep a static credential confidential - its binary is on
  the end user's device - so presenting a client secret or `private_key_jwt`
  assertion is refused with the same generic `invalid_client` message as any
  other failure.

  The one exception is the one §8.4 makes: a native client the host
  *explicitly* classifies as confidential (`:client_public?` returning `false`)
  is taken to hold per-instance credentials from dynamic registration, and keeps
  the secret path. An absent `:client_public?` callback is not that
  classification and resolves to public, so a host that wires `:client_native?`
  alone still gets §8.4 enforcement rather than silently accepting a shipped
  secret.

  `:client_native?` itself defaults to `false`, so none of this affects a host
  that has not classified its clients.

  ## Client ID Metadata Documents (CIMD)

  When CIMD (`draft-ietf-oauth-client-id-metadata-document-03`) is enabled and
  the presented `client_id` is a CIMD URL, the client is dereferenced from that
  URL (`AttestoPhoenix.ClientIdMetadata`) rather than looked up in the host
  registry. A CIMD client carries no shared symmetric secret (the document
  validation strips `client_secret_*` and the symmetric auth methods), so it can
  only authenticate as a **public client** (`none` + PKCE) or with
  **`private_key_jwt`** keyed by the document's `jwks` / `jwks_uri`. The Basic /
  body-secret paths therefore never authenticate a CIMD client: a `client_secret`
  presented for a CIMD `client_id` fails the registered-method check with the
  generic `invalid_client` message like any other failed authentication. CIMD
  resolution takes precedence over a colliding host registry entry on every
  authentication path. A stale host secret therefore cannot authenticate a
  URL whose validated document requires `none` or `private_key_jwt`.

  ## Policy

  The one decision that differs between callers is carried as data on
  `AttestoPhoenix.ClientAuthentication.Policy`:

    * `:allow_public` - whether a client identified without a secret/assertion
      may be resolved as a registered public client (RFC 6749 §2.1). The caller
      remains responsible for endpoint controls such as PKCE on authorization
      grants or exact token-owner binding at revocation. Registered-method and
      public-client checks prevent a confidential client from using this path.
      When `false`, a body `client_id` without a secret is rejected with
      `invalid_client` "client authentication required".
    * `:assertion_audiences` - the acceptable `aud` values for a
      `private_key_jwt` assertion (RFC 7523 §3: the authorization server
      identifier, commonly the issuer or token endpoint URL).
    * `:assertion_max_lifetime` - the maximum assertion lifetime, in seconds,
      and the replay-record TTL (RFC 7523 §3).
    * `:assertion_signing_algs` - the trusted JOSE algorithm allowlist for the
      assertion.
    * `:assertion_enforce_fapi_alg_policy` - whether trusted assertion keys must
      also satisfy FAPI's algorithm and Edwards-curve restrictions. RSA keys
      require at least 2048 bits under every policy. `nil` preserves the
      explicit-algorithm behavior of older policy structs.
    * `:allowed_methods` - the authentication methods admitted by the endpoint.
    * `:basic_precedence` - whether a Basic header wins over body credentials.
    * `:honor_configured_methods` - whether the endpoint also applies the
      configured `token_endpoint_auth_methods_supported` allowlist.

  ## Return value

  `authenticate/4` returns `{:ok, %Result{client, client_id, method}}` or
  `{:error, %AttestoPhoenix.OAuthError{}}`. `authenticate_with_context/4`
  keeps the same successful return and adds transport context to errors for
  endpoints that must distinguish `Authorization`-header authentication attempts
  while rendering. Both functions read only data: request header values and
  parsed body params. For backward compatibility, their first argument may be
  the existing list of `Authorization` values. Callers that support
  `attest_jwt_client_auth` pass a map with `:authorization`,
  `:oauth_client_attestation`, and `:oauth_client_attestation_pop` lists. It
  never touches a conn and never emits an event - the caller renders the
  result/error and emits whatever audit event it owns.

  ## Security details preserved

    * On an unknown/revoked client, the optional
      `verify_dummy_client_secret/1` callback runs so the lookup-failure path
      matches the wrong-secret path in observable timing (RFC 6749 §2.3 /
      OWASP). The legacy fallback invokes `verify_client_secret/2` with
      `:unknown_client` and contains callback failures; it remains through 5.x
      and is removed in 6.0.
    * Every client-authentication failure returns the single generic
      `invalid_client` "client authentication failed" message, so an attacker
      cannot tell an unknown client from a wrong secret.
    * Assertion and wallet-attestation replay callbacks classify only the exact
      `{:error, :replay}` result as a replay. Any other non-success result is an
      integration or storage fault and raises instead of falsely attributing an
      attack.
    * Presenting more than one authentication method is rejected with
      `invalid_request` (RFC 6749 §2.3).
  """

  alias Attesto.{ClientAssertion, JWS, MTLS, WalletAttestation}
  alias AttestoPhoenix.{Callback, ClientClassification, ClientIdMetadata, Config, DPoP.Adapter, OAuthError, ReplayClaim}
  alias AttestoPhoenix.ClientIdMetadata.Client, as: CIMDClient
  alias AttestoPhoenix.RequestContext
  alias AttestoPhoenix.Store.NonceStore

  require Logger

  defmodule Policy do
    @moduledoc """
    The per-caller policy for `AttestoPhoenix.ClientAuthentication`.

    See the parent module for the meaning of each field. Expressed as data so
    a caller passes its policy rather than toggling a behaviour flag inside the
    core.
    """

    alias AttestoPhoenix.Config

    @type t :: %__MODULE__{
            allow_public: boolean(),
            assertion_audiences: [String.t()],
            assertion_max_lifetime: pos_integer(),
            assertion_signing_algs: [String.t()],
            assertion_enforce_fapi_alg_policy: boolean() | nil,
            allow_cimd_clients: boolean(),
            allowed_methods: [method()],
            basic_precedence: boolean(),
            honor_configured_methods: boolean()
          }

    @type method ::
            :client_secret_basic
            | :client_secret_post
            | :private_key_jwt
            | :attest_jwt_client_auth
            | :tls_client_auth
            | :self_signed_tls_client_auth
            | :none

    @all_methods [
      :client_secret_basic,
      :client_secret_post,
      :private_key_jwt,
      :attest_jwt_client_auth,
      :tls_client_auth,
      :self_signed_tls_client_auth,
      :none
    ]

    @enforce_keys [
      :allow_public,
      :assertion_audiences,
      :assertion_max_lifetime,
      :assertion_signing_algs
    ]
    defstruct [
      :allow_public,
      :assertion_audiences,
      :assertion_max_lifetime,
      :assertion_signing_algs,
      :assertion_enforce_fapi_alg_policy,
      allow_cimd_clients: true,
      allowed_methods: @all_methods,
      basic_precedence: false,
      honor_configured_methods: true
    ]

    @client_assertion_max_lifetime 300

    @type endpoint ::
            :token
            | :par
            | :introspection
            | :device_authorization
            | :backchannel_authentication
            | :revocation

    @doc """
    Build the client-authentication policy for an endpoint.

    This is the authoritative endpoint matrix. The client-authentication
    methods themselves remain constrained by the server catalog and each
    client's registered method; `allow_public` controls whether a registered
    public client may use `none`. PAR and revocation follow the token endpoint's
    public-client rules. Revocation retains Basic precedence over redundant
    body credentials.
    """
    @spec for_endpoint(Config.t(), endpoint()) :: t()
    def for_endpoint(%Config{} = config, endpoint) do
      {allow_public, assertion_audiences} = public_and_audiences(config, endpoint)

      {allowed_methods, basic_precedence, honor_configured_methods, allow_cimd_clients} =
        authentication_controls(endpoint)

      %__MODULE__{
        allow_public: allow_public,
        assertion_audiences: assertion_audiences,
        assertion_max_lifetime: @client_assertion_max_lifetime,
        assertion_signing_algs: config.client_auth_signing_algs,
        assertion_enforce_fapi_alg_policy: config.client_auth_enforce_fapi_alg_policy,
        allow_cimd_clients: allow_cimd_clients,
        allowed_methods: allowed_methods,
        basic_precedence: basic_precedence,
        honor_configured_methods: honor_configured_methods
      }
    end

    defp public_and_audiences(config, :token), do: {true, Config.client_assertion_audiences(config)}

    defp public_and_audiences(config, :par), do: {true, [config.issuer]}
    defp public_and_audiences(config, :introspection), do: {false, [config.issuer]}
    defp public_and_audiences(config, :device_authorization), do: {true, [config.issuer]}

    defp public_and_audiences(config, :backchannel_authentication),
      do: {false, Config.client_assertion_audiences(config)}

    defp public_and_audiences(config, :revocation), do: {true, [config.issuer]}

    defp authentication_controls(:revocation), do: {@all_methods, true, true, true}

    defp authentication_controls(endpoint) when endpoint in [:introspection, :backchannel_authentication],
      do: {@all_methods, false, true, false}

    defp authentication_controls(_endpoint), do: {@all_methods, false, true, true}
  end

  defmodule Result do
    @moduledoc """
    The authenticated client and how it authenticated.

    `:client` is the opaque host client value returned by `:load_client`,
    `:client_id` is the OAuth identifier (RFC 6749 §2.2) carried by the
    credentials (the Basic/body `client_id` or the assertion `sub`). When the
    host's optional `:client_id` callback supplies an identifier, it must agree
    exactly with the credential-carried value. Library-produced successful
    results therefore always contain a non-empty `client_id`; the field remains
    optional on the public struct for source compatibility. `:method` is the
    RFC 6749 §2.3 / OIDC Core §9 authentication method
    (`:client_secret_basic`, `:client_secret_post`, `:private_key_jwt`,
    `:tls_client_auth`, `:self_signed_tls_client_auth`,
    `:attest_jwt_client_auth`, or `:none` for the public-client path).
    `:attestation_jkt` carries the verified Client Instance Key thumbprint only
    for attestation authentication; refresh families must remain bound to it.
    """

    @type method ::
            :client_secret_basic
            | :client_secret_post
            | :private_key_jwt
            | :attest_jwt_client_auth
            | :tls_client_auth
            | :self_signed_tls_client_auth
            | :none

    @type t :: %__MODULE__{
            client: term(),
            client_id: String.t() | nil,
            attestation_jkt: String.t() | nil,
            method: method()
          }

    @enforce_keys [:client, :method]
    defstruct [:client, :client_id, :method, :attestation_jkt]
  end

  defmodule ErrorContext do
    @moduledoc """
    Transport facts known while classifying client authentication.

    `:authorization_scheme` is the request-header authentication scheme the
    client attempted, `"Basic"` for a present but unusable scheme token, or
    `nil` when no `Authorization` header was present. It is intentionally
    detached from the error code: callers decide whether a particular OAuth
    error should be rendered with a challenge.
    """

    @type t :: %__MODULE__{
            authorization_scheme: String.t() | nil,
            client_id: String.t() | nil
          }

    defstruct [:authorization_scheme, :client_id]
  end

  # RFC 6749 §5.2 error codes.
  @error_invalid_request "invalid_request"
  @error_invalid_client "invalid_client"

  @auth_scheme_re ~r/\A[!#$%&'*+\-.^_`|~0-9A-Za-z]+\z/

  # Generic, non-revealing message for any failure on the client
  # authentication path (RFC 6749 §2.3): an attacker must not be able to tell
  # an unknown client from a wrong secret.
  @client_auth_failed "client authentication failed"

  # The attestation payload is read before client authentication; this is
  # the bound `Attesto.WalletAttestation` applies when it verifies the JWT.
  @max_attestation_bytes 256 * 1_024

  @registered_auth_methods ~w(client_secret_basic client_secret_post
                              private_key_jwt attest_jwt_client_auth tls_client_auth
                              self_signed_tls_client_auth none)

  @type request_headers ::
          [String.t()]
          | %{
              optional(:authorization) => [String.t()],
              optional(:oauth_client_attestation) => [String.t()],
              optional(:oauth_client_attestation_pop) => [String.t()],
              optional(:client_certificate) => map() | nil
            }

  @doc false
  @spec authenticate_request(Plug.Conn.t(), map(), Config.t(), Policy.endpoint()) ::
          {:ok, Result.t()} | {:error, OAuthError.t()}
  def authenticate_request(%Plug.Conn{} = conn, params, %Config{} = config, endpoint) when is_map(params) do
    authenticate(
      RequestContext.client_auth_headers(conn, config),
      params,
      config,
      Policy.for_endpoint(config, endpoint)
    )
  end

  @doc false
  @spec authenticate_request_with_context(Plug.Conn.t(), map(), Config.t(), Policy.endpoint()) ::
          {:ok, Result.t()} | {:error, OAuthError.t(), ErrorContext.t()}
  def authenticate_request_with_context(%Plug.Conn{} = conn, params, %Config{} = config, endpoint)
      when is_map(params) do
    authenticate_with_context(
      RequestContext.client_auth_headers(conn, config),
      params,
      config,
      Policy.for_endpoint(config, endpoint)
    )
  end

  @doc """
  Authenticate the client from the request's `Authorization` header values and
  body params (RFC 6749 §2.3).

  `request_headers` may be the list of `Authorization` header values (the
  backward-compatible form) or a map containing `:authorization`,
  `:oauth_client_attestation`, and `:oauth_client_attestation_pop` value lists.
  `params` is the parsed request body. Returns `{:ok, %Result{}}` or
  `{:error, %AttestoPhoenix.OAuthError{}}`.
  """
  @spec authenticate(request_headers(), map(), Config.t(), Policy.t()) ::
          {:ok, Result.t()} | {:error, OAuthError.t()}
  def authenticate(request_headers, params, %Config{} = config, %Policy{} = policy)
      when (is_list(request_headers) or is_map(request_headers)) and is_map(params) do
    case authenticate_with_context(request_headers, params, config, policy) do
      {:ok, %Result{} = result} -> {:ok, result}
      {:error, %OAuthError{} = err, %ErrorContext{}} -> {:error, err}
    end
  end

  @doc """
  Authenticates the client and preserves client-authentication transport context
  on errors.

  The successful return matches `authenticate/4`. Error returns add an
  `%ErrorContext{}` naming the `Authorization` scheme when the request attempted
  header authentication; endpoint callers use it to apply RFC 6749 §5.2 401
  challenge rules without re-reading the conn.
  """
  @spec authenticate_with_context(request_headers(), map(), Config.t(), Policy.t()) ::
          {:ok, Result.t()} | {:error, OAuthError.t(), ErrorContext.t()}
  def authenticate_with_context(request_headers, params, %Config{} = config, %Policy{} = policy)
      when (is_list(request_headers) or is_map(request_headers)) and is_map(params) do
    request_headers = normalize_request_headers(request_headers)
    context = error_context(request_headers, params)

    case do_authenticate(request_headers, params, config, policy) do
      {:ok, %Result{} = result} ->
        case require_allowed_client_type(result, policy) do
          {:ok, %Result{} = allowed} -> {:ok, allowed}
          {:error, %OAuthError{} = err} -> {:error, err, %{context | client_id: result.client_id || context.client_id}}
        end

      {:error, %OAuthError{} = err} ->
        {:error, err, context}
    end
  end

  # A Client ID Metadata Document proves control of a URL and its key, but it is
  # not a host registration. Endpoints that expose arbitrary token state or
  # initiate confidential-only grants must therefore reject it even when the
  # document declares private_key_jwt.
  defp require_allowed_client_type(%Result{client: %CIMDClient{}}, %Policy{allow_cimd_clients: false}) do
    {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_unsupported)}
  end

  defp require_allowed_client_type(%Result{} = result, %Policy{}), do: {:ok, result}

  defp require_allowed_client_id(config, %Policy{allow_cimd_clients: false}, client_id) do
    if ClientIdMetadata.cimd_client_id?(client_id, config),
      do: {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_unsupported)},
      else: :ok
  end

  defp require_allowed_client_id(_config, %Policy{}, _client_id), do: :ok

  defp do_authenticate(request_headers, params, config, policy) do
    case fetch_client_credentials(request_headers, params, policy) do
      {:ok, :none, client_id} ->
        # RFC 6749 §2.1: identified but unauthenticated. Permitted only for
        # registered public clients; the caller applies endpoint-specific
        # controls such as PKCE or exact token-owner binding.
        with :ok <- require_client_auth_method(config, policy, :none),
             :ok <- require_allowed_client_id(config, policy, client_id) do
          load_public_client(config, client_id)
        end

      {:ok, :client_secret_basic, client_id, secret} ->
        with :ok <- require_client_auth_method(config, policy, :client_secret_basic) do
          verify_confidential_client(config, client_id, secret, :client_secret_basic)
        end

      {:ok, :client_secret_post, client_id, secret} ->
        with :ok <- require_client_auth_method(config, policy, :client_secret_post) do
          verify_confidential_client(config, client_id, secret, :client_secret_post)
        end

      {:ok, :private_key_jwt, assertion} ->
        with :ok <- require_client_auth_method(config, policy, :private_key_jwt) do
          verify_private_key_jwt_client(config, policy, assertion)
        end

      {:ok, :attest_jwt_client_auth, attestation, pop, presented_client_id} ->
        with :ok <- require_client_auth_method(config, policy, :attest_jwt_client_auth) do
          verify_attested_client(config, policy, attestation, pop, presented_client_id)
        end

      {:ok, :mtls_client_auth, client_id, certificate} ->
        verify_mtls_client(config, policy, client_id, certificate)

      {:error, _} = err ->
        err
    end
  end

  defp normalize_request_headers(headers) when is_list(headers) do
    %{
      authorization: headers,
      oauth_client_attestation: [],
      oauth_client_attestation_pop: [],
      client_certificate: nil
    }
  end

  defp normalize_request_headers(headers) when is_map(headers) do
    %{
      authorization: header_values(headers, :authorization, "authorization"),
      oauth_client_attestation: header_values(headers, :oauth_client_attestation, "oauth-client-attestation"),
      oauth_client_attestation_pop:
        header_values(headers, :oauth_client_attestation_pop, "oauth-client-attestation-pop"),
      client_certificate: Map.get(headers, :client_certificate, Map.get(headers, "client_certificate"))
    }
  end

  defp header_values(headers, atom_key, string_key) do
    case Map.get(headers, atom_key, Map.get(headers, string_key, [])) do
      values when is_list(values) -> values
      value when is_binary(value) -> [value]
      _other -> []
    end
  end

  defp error_context(request_headers, params) do
    %ErrorContext{
      authorization_scheme: authorization_scheme(request_headers.authorization),
      client_id: candidate_client_id(request_headers, params)
    }
  end

  defp candidate_client_id(request_headers, params) do
    presented_client_id(params) ||
      basic_header_client_id(request_headers.authorization) ||
      assertion_candidate_client_id(params) ||
      attestation_candidate_client_id(request_headers.oauth_client_attestation)
  end

  defp basic_header_client_id(["Basic " <> encoded | _rest]) when byte_size(encoded) <= 4_096 do
    with {:ok, decoded} <- Base.decode64(encoded),
         [client_id, _secret] <- String.split(decoded, ":", parts: 2),
         decoded_id when is_binary(decoded_id) and decoded_id != "" <- URI.decode_www_form(client_id) do
      decoded_id
    else
      _other -> nil
    end
  rescue
    _error -> nil
  end

  defp basic_header_client_id(_headers), do: nil

  defp assertion_candidate_client_id(%{"client_assertion" => assertion})
       when is_binary(assertion) and assertion != "" do
    case ClientAssertion.peek_client_id(assertion) do
      {:ok, client_id} -> client_id
      _other -> nil
    end
  end

  defp assertion_candidate_client_id(_params), do: nil

  defp attestation_candidate_client_id([attestation]) when is_binary(attestation) and attestation != "" do
    case attested_client_id(attestation, nil) do
      {:ok, client_id} -> client_id
      _other -> nil
    end
  end

  defp attestation_candidate_client_id(_headers), do: nil

  defp authorization_scheme([]), do: nil

  defp authorization_scheme([header | _]) when is_binary(header) do
    scheme =
      header
      |> String.trim_leading()
      |> String.split(~r/\s+/, parts: 2)
      |> List.first()
      |> valid_authorization_scheme()

    scheme || "Basic"
  end

  defp authorization_scheme([_header | _]), do: "Basic"
  defp authorization_scheme(_headers), do: nil

  defp valid_authorization_scheme(scheme) when is_binary(scheme) and scheme != "" do
    if Regex.match?(@auth_scheme_re, scheme), do: scheme
  end

  defp valid_authorization_scheme(_scheme), do: nil

  # RFC 6749 §2.3: a client MUST NOT use more than one authentication method.
  #
  # The multiplicity decision turns on a careful reading of RFC 6749 §2.3.1: a
  # bare body `client_id` is *identification* (RFC 6749 §2.3.1, "The client
  # MAY ... include the client identifier"), not a second authentication
  # method. Only a second *credential* (a `client_secret` or a
  # `client_assertion`) alongside Basic is the forbidden double authentication
  # (RFC 6749 §2.3). When Basic is present its userid is the authoritative
  # `client_id`, so a body `client_id` is permitted iff it agrees with it; a
  # conflicting body `client_id` is an internally inconsistent request and is
  # rejected before any credential is verified.
  defp fetch_client_credentials(
         %{authorization: header} = request_headers,
         params,
         %Policy{basic_precedence: true} = policy
       ) do
    case header do
      ["Basic " <> encoded | _rest] ->
        # RFC 7009's established behavior is intentionally Basic-first: body
        # credentials are ignored whenever a Basic header is present, even if
        # the body also carries a client secret or assertion.
        decode_basic_credentials(encoded)

      _other ->
        fetch_non_basic_credentials(request_headers, params, policy)
    end
  end

  defp fetch_client_credentials(request_headers, params, policy) do
    fetch_non_basic_credentials(request_headers, params, policy)
  end

  defp fetch_non_basic_credentials(request_headers, params, policy) do
    header = request_headers.authorization

    cond do
      wallet_attestation_credentials?(request_headers) ->
        fetch_wallet_attestation_credentials(request_headers, params)

      assertion_credentials?(params) ->
        fetch_assertion_credentials(header, params)

      basic_credentials?(header) ->
        fetch_basic_credentials(header, params)

      header != [] ->
        {:error,
         error(@error_invalid_client, "unsupported client authentication scheme", :client_auth_method_unsupported)}

      has_body_secret?(params) ->
        fetch_body_credentials(params, policy)

      mtls_credentials?(request_headers) ->
        fetch_mtls_credentials(request_headers, params)

      true ->
        fetch_body_credentials(params, policy)
    end
  end

  defp mtls_credentials?(%{client_certificate: certificate}), do: not is_nil(certificate)

  defp fetch_mtls_credentials(request_headers, params) do
    case {presented_client_id(params), request_headers.client_certificate} do
      {client_id, %{der: der, proof_of_possession: true} = certificate}
      when is_binary(client_id) and client_id != "" and is_binary(der) and byte_size(der) > 0 ->
        {:ok, :mtls_client_auth, client_id, certificate}

      _other ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_mtls_invalid)}
    end
  end

  defp wallet_attestation_credentials?(request_headers) do
    request_headers.oauth_client_attestation != [] or request_headers.oauth_client_attestation_pop != []
  end

  defp fetch_wallet_attestation_credentials(request_headers, params) do
    if request_headers.authorization != [] or has_body_auth_credential?(params) do
      {:error, error(@error_invalid_request, "multiple client authentication methods", :multiple_client_auth_methods)}
    else
      case {request_headers.oauth_client_attestation, request_headers.oauth_client_attestation_pop} do
        {[attestation], [pop]} when is_binary(attestation) and attestation != "" and is_binary(pop) and pop != "" ->
          {:ok, :attest_jwt_client_auth, attestation, pop, presented_client_id(params)}

        _other ->
          {:error, error(@error_invalid_client, @client_auth_failed, :client_attestation_invalid)}
      end
    end
  end

  defp has_body_auth_credential?(params), do: has_body_secret?(params) or assertion_credentials?(params)

  defp presented_client_id(%{"client_id" => client_id}) when is_binary(client_id) and client_id != "", do: client_id
  defp presented_client_id(_params), do: nil

  defp assertion_credentials?(%{"client_assertion" => assertion}) when is_binary(assertion) and assertion != "",
    do: true

  defp assertion_credentials?(_params), do: false

  defp basic_credentials?(["Basic " <> _]), do: true
  defp basic_credentials?(_header), do: false

  defp fetch_assertion_credentials(header, params) do
    if header != [] or has_body_secret?(params) do
      {:error, error(@error_invalid_request, "multiple client authentication methods", :multiple_client_auth_methods)}
    else
      fetch_private_key_jwt_credentials(
        params["client_assertion_type"],
        params["client_assertion"]
      )
    end
  end

  # RFC 6749 §2.3: a body `client_secret` alongside Basic is two credentials
  # and is rejected before any verification. (A body `client_assertion` is
  # handled earlier by `fetch_assertion_credentials/2`, which rejects it when
  # Basic is present.) Otherwise the Basic userid is the authoritative
  # `client_id` (RFC 6749 §2.3.1): a body `client_id` is mere identification,
  # permitted only when it agrees with the Basic userid and rejected as an
  # internally inconsistent `invalid_request` when it conflicts.
  defp fetch_basic_credentials(["Basic " <> encoded], params) do
    if has_body_secret?(params) do
      {:error, error(@error_invalid_request, "multiple client authentication methods", :multiple_client_auth_methods)}
    else
      reconcile_basic_client_id(decode_basic_credentials(encoded), params)
    end
  end

  defp reconcile_basic_client_id({:ok, :client_secret_basic, basic_id, _secret} = ok, %{"client_id" => body_id})
       when is_binary(body_id) and body_id != "" do
    if body_id == basic_id do
      ok
    else
      {:error, error(@error_invalid_request, "client_id does not match the Basic credentials", :client_id_mismatch)}
    end
  end

  defp reconcile_basic_client_id(decoded, _params), do: decoded

  # RFC 6749 §2.1: a client identified by a body `client_id` and a non-empty
  # `client_secret` authenticates via `client_secret_post`. A body `client_id`
  # without a secret is only the public-client path when the caller's policy
  # allows it; otherwise it is a confidential client that failed to
  # authenticate.
  defp fetch_body_credentials(%{"client_id" => client_id} = params, policy)
       when is_binary(client_id) and client_id != "" do
    case params["client_secret"] do
      secret when is_binary(secret) and secret != "" ->
        {:ok, :client_secret_post, client_id, secret}

      _ ->
        if policy.allow_public do
          {:ok, :none, client_id}
        else
          {:error, error(@error_invalid_client, "client authentication required", :client_auth_required)}
        end
    end
  end

  defp fetch_body_credentials(_params, _policy) do
    {:error, error(@error_invalid_client, "client authentication required", :client_auth_required)}
  end

  # RFC 7617 §2 / RFC 6749 §2.3.1: the userid and password are
  # `application/x-www-form-urlencoded`-encoded, colon-separated, base64.
  defp decode_basic_credentials(encoded) do
    with {:ok, decoded} <- Base.decode64(encoded),
         [client_id, secret] <- String.split(decoded, ":", parts: 2) do
      {:ok, :client_secret_basic, URI.decode_www_form(client_id), URI.decode_www_form(secret)}
    else
      _ -> {:error, error(@error_invalid_client, "malformed Basic authorization header", :malformed_basic_auth)}
    end
  end

  defp fetch_private_key_jwt_credentials(assertion_type, assertion) do
    if assertion_type == ClientAssertion.assertion_type() do
      {:ok, :private_key_jwt, assertion}
    else
      {:error, error(@error_invalid_client, @client_auth_failed, :client_assertion_invalid)}
    end
  end

  defp require_client_auth_method(config, %Policy{} = policy, method) do
    cond do
      method not in policy.allowed_methods ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_unsupported)}

      not policy.honor_configured_methods ->
        :ok

      true ->
        require_configured_client_auth_method(config, method)
    end
  end

  defp require_configured_client_auth_method(config, method) do
    if Atom.to_string(method) in Config.token_endpoint_auth_methods_supported(config),
      do: :ok,
      else: {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_unsupported)}
  end

  # A server-wide allowlist does not authorize a client to switch away from
  # its registered authentication method. The host callback is trusted registry
  # data, never a request parameter. Even a single server-wide method cannot
  # establish what an opaque client previously registered. Without the lookup,
  # only an explicitly classified public client can use the none path.
  defp require_registered_client_auth_method(_config, %CIMDClient{metadata: metadata}, method) do
    presented = Atom.to_string(method)
    declared = ClientIdMetadata.auth_methods(metadata)

    if presented in declared do
      :ok
    else
      registered = diagnostic_registered_method(declared)
      emit_method_mismatch(registered, presented, :method_mismatch, false)
      {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_mismatch)}
    end
  end

  defp require_registered_client_auth_method(config, client, method) do
    presented = Atom.to_string(method)

    case registered_client_auth_method(config, client) do
      {:ok, ^presented} ->
        :ok

      {:ok, registered} ->
        observed? =
          Config.client_secret_auth_method_policy(config) == :observe and
            registered in ["client_secret_basic", "client_secret_post"] and
            presented in ["client_secret_basic", "client_secret_post"]

        emit_method_mismatch(registered, presented, :method_mismatch, observed?)

        if observed?,
          do: :ok,
          else: {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_mismatch)}

      {:error, reason} ->
        emit_method_mismatch(nil, presented, reason, false)
        {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_mismatch)}
    end
  end

  defp emit_method_mismatch(registered, presented, reason, observed?) do
    :telemetry.execute(
      [:attesto_phoenix, :client_authentication, :method_mismatch],
      %{count: 1},
      %{
        registered_method: registered,
        presented_method: presented,
        reason: reason,
        outcome: if(observed?, do: :observed, else: :rejected)
      }
    )
  end

  defp diagnostic_registered_method([registered]), do: registered
  defp diagnostic_registered_method([_first, _second | _rest]), do: :multiple

  defp registered_client_auth_method(config, client) do
    case Config.client_auth_method_fun(config) do
      nil -> classified_public_auth_method(config, client)
      callback -> normalize_registered_auth_method(invoke(callback, [client]))
    end
  end

  defp normalize_registered_auth_method({:ok, method}), do: normalize_registered_auth_method_value(method)
  defp normalize_registered_auth_method(method), do: normalize_registered_auth_method_value(method)

  defp normalize_registered_auth_method_value(method) when is_atom(method),
    do: normalize_registered_auth_method_value(Atom.to_string(method))

  defp normalize_registered_auth_method_value(method) when method in @registered_auth_methods, do: {:ok, method}
  defp normalize_registered_auth_method_value(_other), do: {:error, :unknown_registered_method}

  defp classified_public_auth_method(config, client) do
    if client_public?(config, client) do
      {:ok, "none"}
    else
      {:error, :missing_registered_method}
    end
  end

  defp has_body_secret?(%{"client_secret" => secret}) when is_binary(secret) and secret != "", do: true

  defp has_body_secret?(_params), do: false

  # The `:load_client` callback's contract (see `AttestoPhoenix.Config`)
  # carries both existence and the revocation gate: `{:ok, client}`,
  # `{:error, :not_found}`, or `{:error, :revoked}`. Revocation is therefore
  # checked here without a separate predicate (RFC 7009 semantics for an
  # already-revoked client).
  defp verify_confidential_client(config, _client_id, "", _method) do
    reject_confidential_client(config, Config.verify_client_secret_fun(config), "", :client_secret_invalid)
  end

  defp verify_confidential_client(config, client_id, secret, method) do
    verify_client_secret = Config.verify_client_secret_fun(config)

    # A CIMD URL can never use a symmetric secret. Refuse it before resolving
    # the remote document so one invalid Basic/post request cannot trigger
    # network work, but retain the same dummy-secret path as an unknown client.
    if ClientIdMetadata.cimd_client_id?(client_id, config) do
      reject_confidential_client(config, verify_client_secret, secret, :client_auth_method_mismatch)
    else
      case resolve_client_detailed(config, client_id) do
        {:ok, client} ->
          verify_resolved_confidential_client(config, client, client_id, secret, method, verify_client_secret)

        {:error, :revoked} ->
          reject_confidential_client(config, verify_client_secret, secret, :client_revoked)

        {:error, _reason} ->
          reject_confidential_client(config, verify_client_secret, secret, :client_unknown)
      end
    end
  end

  defp verify_resolved_confidential_client(config, client, client_id, secret, method, verify_client_secret) do
    case require_registered_client_auth_method(config, client, method) do
      :ok ->
        verify_confidential_client_secret(config, client, client_id, secret, method, verify_client_secret)

      {:error, _reason} ->
        # A known client using the wrong registered method must take the same
        # password-work path as an unknown identifier.
        reject_confidential_client(config, verify_client_secret, secret, :client_auth_method_mismatch)
    end
  end

  defp verify_confidential_client_secret(config, client, client_id, secret, method, verify_client_secret) do
    if Callback.invoke_boolean(verify_client_secret, [client, secret], false, :verify_client_secret) do
      result(config, client, client_id, method)
    else
      {:error, error(@error_invalid_client, @client_auth_failed, :client_secret_invalid)}
    end
  end

  # RFC 6749 §2.3 / OWASP: do not leak whether the client exists, is revoked,
  # uses another registered method, or is a CIMD URL. Prefer the explicit
  # one-argument dummy-work callback. Retain the `:unknown_client` call only as
  # a contained compatibility fallback through 5.x; it is removed in 6.0.
  defp reject_confidential_client(config, verify_client_secret, secret, reason) do
    _ = safely_run_dummy_secret_work(config, verify_client_secret, secret)
    {:error, error(@error_invalid_client, @client_auth_failed, reason)}
  end

  defp safely_run_dummy_secret_work(config, verify_client_secret, secret) do
    case Config.verify_dummy_client_secret_fun(config) do
      nil -> invoke(verify_client_secret, [:unknown_client, secret])
      callback -> invoke(callback, [secret])
    end
  rescue
    _error -> false
  catch
    _kind, _reason -> false
  end

  defp verify_private_key_jwt_client(config, policy, assertion) do
    with {:ok, client_id} <- ClientAssertion.peek_client_id(assertion),
         :ok <- require_allowed_client_id(config, policy, client_id),
         {:ok, client} <- resolve_client_detailed(config, client_id),
         :ok <- require_registered_client_auth_method(config, client, :private_key_jwt),
         {:ok, jwks} <- ClientIdMetadata.client_signing_jwks(config, client),
         {:ok, claims} <-
           ClientAssertion.verify(
             assertion,
             client_id,
             policy.assertion_audiences,
             jwks,
             assertion_verify_opts(policy)
           ),
         {:ok, result} <- result(config, client, client_id, :private_key_jwt),
         :ok <- consume_client_assertion_jti(config, policy, client_id, claims) do
      if List.wrap(claims["aud"]) != [config.issuer] do
        :telemetry.execute(
          [:attesto_phoenix, :client_authentication, :legacy_assertion_audience],
          %{count: 1},
          %{method: :private_key_jwt}
        )
      end

      {:ok, result}
    else
      {:error, :temporarily_unavailable} ->
        {:error, cimd_unavailable_error()}

      {:error, :not_found} ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}

      {:error, :revoked} ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_revoked)}

      {:error, :assertion_replay} ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_assertion_replay)}

      {:error, %OAuthError{} = err} ->
        {:error, err}

      _other ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_assertion_invalid)}
    end
  end

  defp verify_attested_client(config, policy, attestation, pop, presented_client_id) do
    with {:ok, client_id} <- attested_client_id(attestation, presented_client_id),
         :ok <- require_allowed_client_id(config, policy, client_id),
         {:ok, client} <- resolve_client_detailed(config, client_id),
         :ok <- require_registered_client_auth_method(config, client, :attest_jwt_client_auth),
         trusted_jwks when not is_nil(trusted_jwks) <- Config.trusted_wallet_provider_jwks(config),
         {:ok, verified} <-
           WalletAttestation.verify(
             attestation,
             pop,
             wallet_attestation_verify_opts(config, policy, trusted_jwks, client_id)
           ),
         {:ok, result} <- result(config, client, client_id, :attest_jwt_client_auth),
         :ok <- consume_wallet_attestation_replay(config, verified) do
      {:ok, %{result | attestation_jkt: verified.instance_key.jkt}}
    else
      {:error, :temporarily_unavailable} ->
        {:error, cimd_unavailable_error()}

      {:error, :not_found} ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}

      {:error, :revoked} ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_revoked)}

      {:error, :invalid_pop_challenge} ->
        {:error, wallet_attestation_challenge_error(config)}

      {:error, :expired} ->
        {:error,
         OAuthError.new(:use_fresh_attestation, "a fresh Client Attestation is required",
           status: 400,
           reason: :client_attestation_expired
         )}

      {:error, %OAuthError{} = err} ->
        {:error, err}

      _other ->
        {:error, error(@error_invalid_client, @client_auth_failed, :client_attestation_invalid)}
    end
  end

  defp attested_client_id(attestation, presented_client_id) do
    with {:ok, %{"sub" => client_id}} <- JWS.peek_json(attestation, :payload, max_compact_bytes: @max_attestation_bytes),
         true <- is_binary(client_id) and client_id != "",
         true <- is_nil(presented_client_id) or presented_client_id == client_id do
      {:ok, client_id}
    else
      _other -> {:error, :invalid_client_id}
    end
  end

  defp verify_mtls_client(config, policy, client_id, certificate) do
    with :ok <- require_allowed_client_id(config, policy, client_id),
         {:ok, client} <- resolve_client_detailed(config, client_id) do
      authenticate_certificate_client(config, policy, client, client_id, certificate)
    else
      {:error, :temporarily_unavailable} -> {:error, cimd_unavailable_error()}
      {:error, :not_found} -> {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}
      {:error, :revoked} -> {:error, error(@error_invalid_client, @client_auth_failed, :client_revoked)}
      {:error, %OAuthError{} = err} -> {:error, err}
    end
  end

  defp authenticate_certificate_client(config, policy, client, client_id, certificate) do
    case client_mtls_metadata(config, client) do
      {:ok, metadata} ->
        authenticate_registered_mtls_client(config, policy, client, client_id, certificate, metadata)

      :not_registered ->
        authenticate_certificate_bearing_public(config, policy, client, client_id)

      {:error, _reason} ->
        Logger.warning("AttestoPhoenix client mTLS metadata callback reported an error; client authentication denied")

        {:error, error(@error_invalid_client, @client_auth_failed, :client_mtls_invalid)}
    end
  end

  defp authenticate_registered_mtls_client(config, policy, client, client_id, certificate, metadata) do
    with {:ok, method} <- mtls_method(metadata),
         :ok <- require_client_auth_method(config, policy, method),
         :ok <- require_registered_client_auth_method(config, client, method),
         :ok <- require_mtls_transport(method, certificate),
         {:ok, metadata} <- maybe_resolve_self_signed_jwks(config, client, method, metadata),
         :ok <- MTLS.authenticate_client(certificate.der, method, metadata),
         {:ok, result} <- result(config, client, client_id, method) do
      {:ok, result}
    else
      {:error, %OAuthError{} = err} -> {:error, err}
      _other -> {:error, error(@error_invalid_client, @client_auth_failed, :client_mtls_invalid)}
    end
  end

  defp authenticate_certificate_bearing_public(config, policy, client, client_id) do
    with true <- policy.allow_public,
         :ok <- require_client_auth_method(config, policy, :none),
         :ok <- require_registered_client_auth_method(config, client, :none),
         true <- client_public?(config, client),
         {:ok, result} <- result(config, client, client_id, :none) do
      {:ok, result}
    else
      false -> {:error, error(@error_invalid_client, @client_auth_failed, :client_not_public)}
      {:error, %OAuthError{} = err} -> {:error, err}
      _other -> {:error, error(@error_invalid_client, @client_auth_failed, :client_mtls_invalid)}
    end
  end

  defp client_mtls_metadata(config, client) do
    case Config.client_mtls_metadata_fun(config) do
      nil ->
        :not_registered

      callback ->
        case invoke(callback, [client]) do
          {:ok, metadata} when is_map(metadata) -> {:ok, metadata}
          metadata when is_map(metadata) -> {:ok, metadata}
          nil -> :not_registered
          {:error, _reason} -> {:error, :metadata_lookup_failed}
          _other -> {:error, :invalid_metadata_result}
        end
    end
  end

  defp mtls_method(metadata) do
    case Map.get(metadata, "token_endpoint_auth_method", Map.get(metadata, :token_endpoint_auth_method)) do
      "tls_client_auth" -> {:ok, :tls_client_auth}
      :tls_client_auth -> {:ok, :tls_client_auth}
      "self_signed_tls_client_auth" -> {:ok, :self_signed_tls_client_auth}
      :self_signed_tls_client_auth -> {:ok, :self_signed_tls_client_auth}
      _other -> {:error, :invalid_mtls_method}
    end
  end

  defp require_mtls_transport(:tls_client_auth, %{proof_of_possession: true, chain_validated: true}), do: :ok
  defp require_mtls_transport(:self_signed_tls_client_auth, %{proof_of_possession: true}), do: :ok
  defp require_mtls_transport(_method, _certificate), do: {:error, :untrusted_client_certificate}

  defp maybe_resolve_self_signed_jwks(_config, _client, :tls_client_auth, metadata), do: {:ok, metadata}

  defp maybe_resolve_self_signed_jwks(config, client, :self_signed_tls_client_auth, metadata) do
    case client_jwks(config, client) do
      {:ok, jwks} -> {:ok, Map.put(metadata, "jwks", jwks)}
      {:error, _reason} = error -> error
    end
  end

  defp wallet_attestation_verify_opts(config, policy, trusted_jwks, presented_client_id) do
    opts = [
      trusted_wallet_provider_jwks: trusted_jwks,
      audience: config.issuer,
      accepted_algs: policy.assertion_signing_algs
    ]

    opts =
      case policy.assertion_enforce_fapi_alg_policy do
        value when is_boolean(value) -> Keyword.put(opts, :enforce_fapi_alg_policy, value)
        nil -> opts
      end

    opts
    |> maybe_put_client_id(presented_client_id)
    |> maybe_put_wallet_attestation_challenge_check(config)
  end

  defp maybe_put_wallet_attestation_challenge_check(opts, %Config{wallet_attestation_challenge_store: nil}), do: opts

  defp maybe_put_wallet_attestation_challenge_check(opts, %Config{wallet_attestation_challenge_store: store} = config) do
    Keyword.put(opts, :challenge_check, fn challenge ->
      if is_binary(challenge) and challenge != "" and NonceStore.valid?(config, store, challenge),
        do: :ok,
        else: {:error, :invalid_pop_challenge}
    end)
  end

  defp wallet_attestation_challenge_error(%Config{wallet_attestation_challenge_store: store} = config) do
    OAuthError.new(:use_attestation_challenge, "a fresh Client Attestation Challenge is required",
      status: 400,
      reason: :client_attestation_challenge_required,
      headers: [{"oauth-client-attestation-challenge", NonceStore.issue(config, store)}]
    )
  end

  defp maybe_put_client_id(opts, client_id) when is_binary(client_id) and client_id != "",
    do: Keyword.put(opts, :client_id, client_id)

  defp maybe_put_client_id(opts, _client_id), do: opts

  defp consume_wallet_attestation_replay(config, %{replay_key: replay_key, replay_ttl: replay_ttl}) do
    consume_replay_claim(
      config,
      "client_attestation:" <> replay_key,
      replay_ttl,
      :attestation_replay
    )
  end

  defp assertion_verify_opts(%Policy{} = policy) do
    opts = [
      max_lifetime: policy.assertion_max_lifetime,
      accepted_algs: policy.assertion_signing_algs
    ]

    case policy.assertion_enforce_fapi_alg_policy do
      value when is_boolean(value) -> Keyword.put(opts, :enforce_fapi_alg_policy, value)
      nil -> opts
    end
  end

  # A CIMD client's `private_key_jwt` verification keys are the document's
  # `jwks` / `jwks_uri` (RFC 7523 / OIDC Core §9), not the host's `:client_jwks`
  # callback. A document that carried neither has no keys, so `private_key_jwt`
  # is impossible for it and authentication fails closed.
  defp client_jwks(config, client), do: ClientIdMetadata.client_jwks(config, client)

  defp consume_client_assertion_jti(config, policy, client_id, %{"jti" => jti}) when is_binary(jti) and jti != "" do
    key = client_assertion_replay_key(client_id, jti)
    consume_replay_claim(config, key, policy.assertion_max_lifetime, :assertion_replay)
  end

  defp consume_client_assertion_jti(_config, _policy, _client_id, _claims), do: {:error, :missing_jti}

  # A replay decision is security data, while every other non-success result is
  # an integration or storage fault. Do not turn an unavailable/malformed
  # replay boundary into a false attack classification: callers render the
  # exact replay result as generic invalid_client, while faults raise loudly.
  defp consume_replay_claim(config, key, ttl, replay_error) do
    case ReplayClaim.commit(Adapter.replay_check(config), key, ttl) do
      :ok ->
        :ok

      {:error, :replay} ->
        {:error, replay_error}
    end
  end

  defp client_assertion_replay_key(client_id, jti) do
    digest = :crypto.hash(:sha256, "#{client_id}\0#{jti}")
    "client_assertion:" <> Base.url_encode64(digest, padding: false)
  end

  # RFC 6749 §2.1: a client identified without a secret may proceed only if
  # it is a public client. A successful `:load_client` identifies the record,
  # but a confidential client MUST authenticate with a secret or other
  # registered method (RFC 6749 §2.3.1). The host's `:client_public?` callback
  # is the public/confidential discriminator; it MUST return `true` for the
  # secretless path to be allowed. Callers then apply endpoint controls: PKCE
  # and authorization-request binding for grants, or exact token-owner binding
  # for revocation. A revoked or unknown client, and a confidential client
  # presenting no credential, fails closed with the single generic message.
  defp load_public_client(config, client_id) do
    with {:ok, client} <- resolve_client_detailed(config, client_id),
         :ok <- require_registered_client_auth_method(config, client, :none),
         true <- client_public?(config, client),
         {:ok, result} <- result(config, client, client_id, :none) do
      {:ok, result}
    else
      {:error, :temporarily_unavailable} -> {:error, cimd_unavailable_error()}
      {:error, :not_found} -> {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}
      {:error, :revoked} -> {:error, error(@error_invalid_client, @client_auth_failed, :client_revoked)}
      false -> {:error, error(@error_invalid_client, @client_auth_failed, :client_not_public)}
      {:error, %OAuthError{} = err} -> {:error, err}
      _other -> {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}
    end
  end

  defp cimd_unavailable_error do
    OAuthError.new(:temporarily_unavailable, "client metadata temporarily unavailable",
      status: 503,
      reason: :client_metadata_unavailable
    )
  end

  # Resolve a client through the same registry/CIMD path used by authentication.
  # Besides the secretless (`none`) and `private_key_jwt` paths, signed-token
  # policy lookup reuses this function so a token's original `client_id` has
  # identical resolution semantics. A CIMD `client_id` (an HTTPS URL, with the
  # feature enabled) is dereferenced and wrapped as `%CIMDClient{metadata: metadata}`; any
  # opaque identifier goes to the host's `:load_client` registry. Every failure
  # becomes `:not_found`, revealing neither which path ran nor whether a client
  # was revoked.
  @doc false
  @spec resolve_client(Config.t(), String.t()) :: {:ok, term()} | {:error, :not_found}
  def resolve_client(%Config{} = config, client_id) do
    case resolve_client_detailed(config, client_id) do
      {:ok, client} -> {:ok, client}
      {:error, _reason} -> {:error, :not_found}
    end
  end

  defp resolve_client_detailed(%Config{} = config, client_id) when is_binary(client_id) and client_id != "" do
    if ClientIdMetadata.cimd_client_id?(client_id, config) do
      resolve_cimd_client(client_id, config)
    else
      resolve_store_client(config, client_id)
    end
  end

  defp resolve_client_detailed(%Config{}, _client_id), do: {:error, :not_found}

  defp resolve_cimd_client(client_id, config) do
    case ClientIdMetadata.resolve(client_id, config) do
      {:ok, metadata} ->
        if ClientIdMetadata.supported_by_server?(metadata, config),
          do: {:ok, %CIMDClient{metadata: metadata}},
          else: {:error, :not_found}

      {:error, reason} ->
        if ClientIdMetadata.transient_error?(reason),
          do: {:error, :temporarily_unavailable},
          else: {:error, :not_found}
    end
  end

  defp resolve_store_client(config, client_id) do
    case Config.client_store_load(config, client_id) do
      {:ok, client} -> {:ok, client}
      {:error, reason} when reason in [:not_found, :revoked] -> {:error, reason}
    end
  end

  # The public/confidential discriminator (RFC 6749 §2.1). Read defensively
  # from the configuration; fail closed (treat as confidential, i.e. not
  # public) when the host has not supplied the callback, so a deployment
  # that forgets it cannot accidentally let confidential clients
  # authenticate without a secret.
  # A CIMD client holds no shared symmetric secret (the document validation
  # strips `client_secret_*` and the symmetric auth methods). Draft 02 §8.2
  # requires authentication when the document declares private_key_jwt; only
  # the none method is public and relies on PKCE downstream. A registered
  # client defers to the host's :client_public? discriminator.
  # Absent the host's `:client_public?` callback the answer normally fails
  # closed to `false`: an unclassified client must not be admitted on the
  # secretless path, because doing so would let anyone who knows a confidential
  # client's `client_id` authenticate as it.
  #
  # For a client the host marked NATIVE that default flips to `true`, because
  # for a native app the fail-closed direction is the other way. RFC 8252 §8.4
  # says an installed app's statically included secret MUST NOT be accepted as
  # proof of identity, so treating an unclassified native client as
  # confidential would accept exactly the credential §8.4 forbids. Marking a
  # client native is itself the deliberate classification that makes it public;
  # `none` + PKCE is the posture §8.1 prescribes for it.
  #
  # One rule, used by BOTH the secretless gate and the §8.4 secret refusal, so
  # the two cannot disagree. An earlier split - fail-closed-to-false here,
  # fail-closed-to-true for §8.4 - left a native client with no
  # `:client_public?` callback refused on both paths and therefore unable to
  # authenticate at all.
  defp client_public?(config, client) do
    case ClientClassification.classify(config, client) do
      :public -> true
      :confidential -> false
      :unknown -> ClientIdMetadata.client_native?(config, client)
    end
  end

  # The authenticated OAuth `client_id` (RFC 6749 §2.2) carried by the
  # credentials is authoritative. A host callback may independently map its
  # opaque client value to an identifier, but accepting a different identifier
  # would authenticate one client while attributing the result to another. An
  # absent mapping leaves the credential-carried identifier in place; a present
  # mapping must agree exactly. CIMD resolution follows the same agreement rule,
  # but obtains the identifier from the validated document and never consults
  # the host callback.
  defp result(config, client, presented_client_id, method)
       when is_binary(presented_client_id) and presented_client_id != "" do
    if native_client_auth_permitted?(config, client, method) do
      case resolved_client_id(config, client) do
        nil -> {:ok, authenticated_result(client, presented_client_id, method)}
        ^presented_client_id -> {:ok, authenticated_result(client, presented_client_id, method)}
        _other -> {:error, error(@error_invalid_client, @client_auth_failed, :client_id_mismatch)}
      end
    else
      {:error, error(@error_invalid_client, @client_auth_failed, :client_auth_method_mismatch)}
    end
  end

  defp result(_config, _client, _presented_client_id, _method) do
    {:error, error(@error_invalid_client, @client_auth_failed, :client_unknown)}
  end

  defp authenticated_result(client, presented_client_id, method) do
    %Result{client: client, client_id: presented_client_id, method: method}
  end

  # RFC 8252 §8.4: an installed native app cannot keep a credential
  # confidential. Its binary is distributed to every user's device, so anything
  # shipped inside it - a `client_secret`, an assertion signing key - is
  # readable by anyone who has the app, and an authorization server that accepts
  # it is authenticating "possession of the app", not "possession of a secret".
  # A client the host marks native (RFC 8252 / `:client_native?`) and public
  # (RFC 6749 §2.1 / `:client_public?`) therefore authenticates with `none`; its
  # security rests on PKCE instead (§8.1, enforced by
  # `AttestoPhoenix.AuthorizationServer.RequestPolicy.require_pkce?/2`).
  #
  # Presenting `client_secret_basic`, `client_secret_post`, or `private_key_jwt`
  # is refused even when the host registry happens to hold a matching credential
  # - silently accepting it would let a secret extracted from one installed copy
  # authenticate as the client forever. The refusal is the single generic
  # `invalid_client` message every other authentication failure returns, so it
  # reveals nothing about the client's registration.
  #
  # RFC 8252 §8.4 carves out exactly one case where a native client may still
  # authenticate: per-instance credentials provisioned by dynamic registration,
  # which are genuinely confidential because no two installs share them. That is
  # the only reason this is scoped to native AND public rather than to native
  # alone, and it is why the host must say so explicitly - see
  # `native_client_public?/2`.
  defp native_client_auth_permitted?(_config, _client, :none), do: true
  defp native_client_auth_permitted?(_config, _client, :attest_jwt_client_auth), do: true

  defp native_client_auth_permitted?(config, client, _method) do
    not native_secret_refused?(config, client)
  end

  # Whether RFC 8252 §8.4 refuses a credential from `client`: true when the host
  # marks it native and it resolves as public.
  #
  # Exposed because the revocation endpoint parses client credentials itself
  # rather than going through `authenticate/4`, and a hand-copied second
  # implementation of this predicate would be free to drift from the one the
  # token, PAR, introspection, device, and CIBA endpoints enforce. There is one
  # rule and one place it lives.
  @doc false
  @spec native_secret_refused?(Config.t(), term()) :: boolean()
  def native_secret_refused?(%Config{} = config, client) do
    ClientIdMetadata.client_native?(config, client) and client_public?(config, client)
  end

  # A CIMD client's identifier is the URL its document is bound to; a registered
  # client's is the host's `:client_id` callback (falling back to the presented
  # identifier in `result/4` when absent).
  defp resolved_client_id(_config, %CIMDClient{metadata: metadata}), do: ClientIdMetadata.client_id(metadata)

  defp resolved_client_id(config, client), do: Config.client_identifier(config, client)

  # Callback invocation delegates to `AttestoPhoenix.Callback`, except that an
  # absent (`nil`) callback is the `:no_callback` sentinel its callers branch
  # on (rather than raising a FunctionClauseError).
  defp invoke(nil, _args), do: :no_callback
  defp invoke(callback, args), do: Callback.invoke(callback, args)

  defp error(code, description, reason) do
    OAuthError.new(code_atom(code), description, status: 400, reason: reason)
  end

  defp code_atom(@error_invalid_request), do: :invalid_request
  defp code_atom(@error_invalid_client), do: :invalid_client
end
