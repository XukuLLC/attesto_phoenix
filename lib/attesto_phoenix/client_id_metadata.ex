defmodule AttestoPhoenix.ClientIdMetadata do
  @moduledoc """
  Integration façade for Client ID Metadata Documents - CIMD
  (`draft-ietf-oauth-client-id-metadata-document-03`, IETF OAuth WG).

  CIMD lets a client identify itself with no prior registration by using an
  HTTPS URL as its `client_id`; the authorization server dereferences that URL
  to a JSON client metadata document and uses it as the client. The pure URL/
  document validation lives in `Attesto.ClientIdMetadata`, the SSRF-guarded
  fetch in `AttestoPhoenix.ClientIdMetadata.Fetcher`, the cache in
  `AttestoPhoenix.ClientIdMetadata.Cache`, and the orchestration in
  `AttestoPhoenix.ClientIdMetadata.Resolver`. This module is the thin seam the
  HTTP endpoints (the authorization endpoint and the token / PAR client
  authentication path) call to decide whether a presented `client_id` is a CIMD
  URL and, when it is, to resolve it into a client.

  ## When CIMD applies

  A presented `client_id` is resolved through CIMD only when both hold
  (`cimd_client_id?/2`):

    * the feature is enabled for the deployment
      (`AttestoPhoenix.Config.client_id_metadata_enabled?/1`), and
    * the `client_id` is a well-formed CIMD URL
      (`Attesto.ClientIdMetadata.client_id_url?/1`).

  An opaque (non-URL) `client_id`, or any `client_id` when the feature is off,
  is left to the host's `:load_client` registry exactly as before - CIMD never
  changes the resolution of a registered client.

  ## The resolved client

  `resolve/2` returns the normalized, string-keyed metadata map
  `Attesto.ClientIdMetadata.validate_document/2` produced (carrying at least
  `client_id` and `redirect_uris`). It is *not* the host's opaque client value,
  so the host's `:client_id` / `:client_redirect_uris` / `:client_jwks`
  callbacks do not apply to it; the accessors here
  (`client_id/1`, `redirect_uris/1`, `jwks/1`) read the document directly, and
  the calling endpoint uses them in place of the host callbacks for a CIMD
  client. A resolved CIMD client authenticates only as a public client
  (`none` + PKCE) or with `private_key_jwt`; the no-symmetric-secret rule the
  document validation enforces guarantees `client_secret_*` can never apply.

  ## redirect_uri policy (RFC 9700 + draft §2)

  RFC 9700 requires the request `redirect_uri` to exact-match one of the
  document's `redirect_uris`; the calling endpoint performs that match through
  the same `Attesto.AuthorizationRequest` path it uses for a registered client,
  feeding it `redirect_uris/1` as the registered set. The draft additionally
  permits requiring the `redirect_uri` to be same-origin (scheme + host + port)
  with the `client_id` URL; `same_origin_redirect_uri?/2` is that check, applied
  by the authorization endpoint when `:require_same_origin_redirect_uri` is set
  (the default).
  """

  alias Attesto.ClientIdMetadata, as: Core
  alias AttestoPhoenix.AuthorizationServer.Metadata
  alias AttestoPhoenix.{Callback, Config}
  alias AttestoPhoenix.ClientIdMetadata.Client
  alias AttestoPhoenix.ClientIdMetadata.{HostPolicy, JWKSResolver, Logo, Resolver}

  @typedoc """
  A resolved CIMD client: the normalized, string-keyed metadata map
  `Attesto.ClientIdMetadata.validate_document/2` returns.
  """
  @type client :: map()

  @doc """
  Returns `true` iff `client_id` must be resolved through CIMD for `config`:
  the feature is enabled and `client_id` is a well-formed CIMD URL.

  This is the single gate the endpoints consult before reaching for the
  resolver, so an opaque `client_id` (or any `client_id` while the feature is
  disabled) is never sent to the network and always flows through the host's
  `:load_client` registry.
  """
  @spec cimd_client_id?(term(), Config.t()) :: boolean()
  def cimd_client_id?(client_id, %Config{} = config) do
    Config.client_id_metadata_enabled?(config) and Core.client_id_url?(client_id)
  end

  @doc """
  Resolve a CIMD `client_id` URL into its normalized client metadata map.

  Delegates to `AttestoPhoenix.ClientIdMetadata.Resolver.resolve/2`. The caller
  is expected to have gated on `cimd_client_id?/2` first; the resolver
  re-validates the URL grammar regardless, so a non-CIMD `client_id` reaching
  here still fails closed. Returns `{:ok, client}` or `{:error, reason}` (a
  fetch, decode, validation, or host-policy failure - never cached).
  """
  @spec resolve(String.t(), Config.t()) :: {:ok, client()} | {:error, Resolver.error()}
  def resolve(client_id, %Config{} = config) when is_binary(client_id) do
    Resolver.resolve(client_id, config)
  end

  @doc """
  The CIMD client's `client_id` - the URL the document was fetched from and is
  bound to (`Attesto.ClientIdMetadata.validate_document/2` guarantees the
  document's `client_id` equals it).
  """
  @spec client_id(client()) :: String.t()
  def client_id(%{"client_id" => client_id}), do: client_id

  @doc """
  The CIMD client's registered redirect URIs (RFC 9700), used by the
  authorization endpoint as the exact-match set in place of the host's
  `:client_redirect_uris` callback. Redirect-based grants require a non-empty
  list; a document declaring only other grants can have an empty list.
  """
  @spec redirect_uris(client()) :: [String.t()]
  def redirect_uris(%{"redirect_uris" => redirect_uris}), do: redirect_uris

  @doc """
  The CIMD client's verification keys for `private_key_jwt` client
  authentication (RFC 7523 / OIDC Core §9), taken from the document's inline
  `jwks` (preferred) or its `jwks_uri`. Returns `nil` when the document carried
  neither, which makes `private_key_jwt` impossible for the client (it then
  authenticates only as a public client).
  """
  @spec jwks(client()) :: map() | String.t() | nil
  def jwks(%{"jwks" => jwks}) when is_map(jwks), do: jwks
  def jwks(%{"jwks_uri" => jwks_uri}) when is_binary(jwks_uri), do: jwks_uri
  def jwks(_client), do: nil

  @doc """
  Resolve the document's public verification keys, fetching `jwks_uri` through
  the configured CIMD fetcher and its DNS, redirect, timeout and size guards.

  Both inline and fetched sets reject private or symmetric key material.
  Valid remote keys may be cached within the live document record, bounded by
  both HTTP freshness and the document's expiry. Evicting or replacing the
  document also discards its remote keys. The configured host allow/block policy
  is checked before lookup, while a valid key cache hit performs no DNS lookup,
  flow-control admission, or other outbound work. A miss is rechecked after
  admission and then fetched under the configured fetcher's DNS and SSRF policy.
  Caches without the optional atomic entry API fetch keys on each request.
  Fetch failures, invalid sets, and responses marked private, no-store, or
  no-cache are never cached.
  """
  @spec resolve_jwks(client(), Config.t()) :: {:ok, map()} | {:error, term()}
  def resolve_jwks(metadata, %Config{} = config) do
    Config.with_request_config(config, fn -> do_resolve_jwks(metadata, config) end)
  end

  defp do_resolve_jwks(metadata, config) do
    case jwks(metadata) do
      keys when is_map(keys) -> validate_jwks(keys)
      uri when is_binary(uri) -> fetch_jwks(metadata, uri, config)
      _ -> {:error, :missing_client_jwks}
    end
  end

  defp fetch_jwks(metadata, uri, config) do
    opts = Config.client_id_metadata(config)

    with {:ok, parsed} <- Core.validate_client_id(uri),
         :ok <- HostPolicy.check(parsed.host, opts),
         {:ok, keys} <- JWKSResolver.resolve(metadata, uri, opts) do
      {:ok, keys}
    else
      _ -> {:error, :missing_client_jwks}
    end
  end

  defp validate_jwks(keys) do
    keys = drop_non_jwk_entries(keys)
    with :ok <- Core.validate_public_jwks(keys), do: {:ok, keys}
  end

  @doc false
  def drop_non_jwk_entries(%{"keys" => keys} = jwks) when is_list(keys) do
    %{jwks | "keys" => Enum.filter(keys, &is_map/1)}
  end

  def drop_non_jwk_entries(jwks), do: jwks

  @doc """
  The CIMD client's declared token endpoint authentication methods (`draft §5`).
  """
  @spec auth_methods(client()) :: [String.t()]
  def auth_methods(metadata) when is_map(metadata), do: Core.auth_methods(metadata)

  @doc """
  Returns `true` if `error` is a transient metadata discovery failure (`draft §6.1`).
  """
  @spec transient_error?(term()) :: boolean()
  def transient_error?(error), do: Resolver.transient_error?(error)

  @doc """
  Returns `true` when at least one declared `token_endpoint_auth_methods_supported` /
  `token_endpoint_auth_method`, `grant_types` (if present), and non-empty
  `response_types` (if present) intersects what this server supports (`draft §5`, `§6`).
  """
  @spec supported_by_server?(client(), Config.t()) :: boolean()
  def supported_by_server?(metadata, %Config{} = config) when is_map(metadata) do
    auth_supported? =
      Enum.any?(Core.auth_methods(metadata), &(&1 in Config.token_endpoint_auth_methods_supported(config)))

    grant_supported? =
      case Map.fetch(metadata, "grant_types") do
        {:ok, grants} when is_list(grants) ->
          Enum.any?(grants, &(&1 in Config.grant_types_supported(config)))

        :error ->
          true
      end

    response_supported? =
      case Map.fetch(metadata, "response_types") do
        {:ok, [_ | _] = types} ->
          Enum.any?(types, &(&1 in Metadata.response_types_supported()))

        _absent_or_empty ->
          true
      end

    auth_supported? and grant_supported? and response_supported?
  end

  @doc """
  SSRF-guarded `logo_uri` prefetch and image content validation (`draft §10.9`).

  Requires the optional `:req` dependency; without it the result is
  `{:error, :req_not_available}`.
  """
  @spec prefetch_logo(String.t() | client() | Client.t(), Config.t(), keyword()) ::
          {:ok, Logo.logo_result()} | {:error, term()}
  def prefetch_logo(client_or_url, %Config{} = config, opts \\ []) do
    Logo.prefetch(client_or_url, config, opts)
  end

  @doc """
  The scopes the CIMD document *declares*, as a list.

  `draft-ietf-oauth-client-id-metadata-document-03` §7 carries the RFC 7591 §2
  client-metadata field set, in which `scope` is an OPTIONAL, space-delimited
  string. A document that omits it declares no scopes, so this returns `[]` — an
  empty *declared* set, never a missing key. A CIMD client therefore has no
  registered scope cap of its own; what an empty declared set grants is host
  policy (typically the scopes the resource owner consents to).

  This is the value `AttestoPhoenix.AuthorizationServer.Token` exposes to a host
  `:authorize_scope` policy as `client.scopes`, so a callback written for a
  registered client's scope list reads a CIMD client as an empty set instead of
  raising `KeyError`.
  """
  @spec scopes(client()) :: [String.t()]
  def scopes(%{"scope" => scope}) when is_binary(scope), do: Attesto.Scope.parse(scope)
  def scopes(_client), do: []

  @doc false
  @spec client_jwks(Config.t(), term()) :: {:ok, map() | list()} | {:error, :missing_client_jwks}
  def client_jwks(%Config{} = config, %Client{metadata: metadata}) do
    case resolve_jwks(metadata, config) do
      {:ok, jwks} -> {:ok, jwks}
      _error -> {:error, :missing_client_jwks}
    end
  end

  def client_jwks(%Config{} = config, client) do
    case Config.client_jwks_fun(config) do
      nil ->
        {:error, :missing_client_jwks}

      callback ->
        case Callback.invoke(callback, [host_client(client)]) do
          {:ok, jwks} when is_map(jwks) or is_list(jwks) -> {:ok, jwks}
          jwks when is_map(jwks) or is_list(jwks) -> {:ok, jwks}
          _other -> {:error, :missing_client_jwks}
        end
    end
  end

  @doc false
  @spec client_jwks_value(Config.t(), term()) :: map() | list() | nil
  def client_jwks_value(%Config{} = config, client) do
    case client_signing_jwks(config, client) do
      {:ok, jwks} -> jwks
      {:error, :missing_client_jwks} -> nil
    end
  end

  @doc false
  @spec client_signing_jwks(Config.t(), term()) :: {:ok, map() | list()} | {:error, :missing_client_jwks}
  def client_signing_jwks(%Config{} = config, client) do
    with {:ok, jwks} <- client_jwks(config, client), do: {:ok, signing_jwks(jwks)}
  end

  # RFC 7517 §5. Keep the original maps so the JWT verifier still applies its
  # own algorithm, kid, and usage checks. A single key and a set disguised as
  # a single key still go through the verifier's strict validation.
  defp signing_jwks(%{"keys" => keys} = jwks) when is_list(keys) and not is_map_key(jwks, "kty"),
    do: %{jwks | "keys" => Enum.filter(keys, &retain_signing_entry?/1)}

  defp signing_jwks(keys) when is_list(keys), do: Enum.filter(keys, &retain_signing_entry?/1)
  defp signing_jwks(jwk), do: jwk

  defp retain_signing_entry?(key) when is_map(key) do
    # Preserve the verifier's strict treatment of private key material on the
    # host callback path. CIMD checks for private material before this step.
    Attesto.Key.private_members?(key) or
      Attesto.JWS.verification_candidates([key], signing_entry_options(key)) != []
  end

  defp retain_signing_entry?(_key), do: false

  # Core can verify an explicitly presented ES256K algorithm, but does not
  # infer it from an unlabelled secp256k1 key.
  defp signing_entry_options(%{"kty" => "EC", "crv" => "secp256k1"}) do
    [malformed_key: :skip, post_quantum: true, presented_alg: "ES256K"]
  end

  defp signing_entry_options(_key), do: [malformed_key: :skip, post_quantum: true]

  @doc false
  @spec host_client(term()) :: term()
  def host_client(%Client{metadata: metadata}) do
    Map.put(metadata, :scopes, scopes(metadata))
  end

  def host_client(client), do: client

  @doc false
  @spec client_native?(Config.t(), term()) :: boolean()
  def client_native?(_config, %Client{}), do: false

  def client_native?(%Config{} = config, client) do
    Callback.invoke_boolean(Config.client_native_fun(config), [client], false, :client_native?)
  end

  @doc false
  @spec load_host_client(Config.t(), String.t()) :: {:ok, term()} | {:error, term()}
  def load_host_client(%Config{} = config, client_id) when is_binary(client_id) do
    if cimd_client_id?(client_id, config) do
      case resolve(client_id, config) do
        {:ok, metadata} -> {:ok, host_client(Client.new(metadata))}
        error -> error
      end
    else
      Config.client_store_load(config, client_id)
    end
  end

  @doc """
  Returns `true` iff `redirect_uri` is same-origin (scheme, host, and port) with
  the CIMD `client_id` URL (draft §2's optional same-origin tightening).

  The port comparison uses each URI's effective port, so an explicit default
  port and an omitted one compare equal. A `redirect_uri` that does not parse as
  an absolute URL with a host is not same-origin.
  """
  @spec same_origin_redirect_uri?(String.t(), String.t()) :: boolean()
  def same_origin_redirect_uri?(client_id, redirect_uri) when is_binary(client_id) and is_binary(redirect_uri) do
    # This comparison is stated in terms of an ORIGIN, so it is only sound for
    # URIs on which Elixir's RFC 3986 parser and the browser's WHATWG parser
    # agree - the browser, not this function, decides where the response
    # actually lands. `Attesto.ClientIdMetadata.validate_document/2` already
    # keeps an ambiguous URI out of a resolved document, so this is the second
    # of two independent barriers rather than the only one; it is here because a
    # public predicate must not depend on its caller having validated first.
    with true <- Attesto.RedirectURI.unambiguous?(redirect_uri),
         true <- Attesto.RedirectURI.unambiguous?(client_id),
         false <- String.contains?(client_id, "#"),
         false <- String.contains?(redirect_uri, "#"),
         {:ok, client_origin} <- Attesto.URI.origin(client_id),
         {:ok, redirect_origin} <- Attesto.URI.origin(redirect_uri) do
      client_origin == redirect_origin
    else
      _ -> false
    end
  end

  def same_origin_redirect_uri?(_client_id, _redirect_uri), do: false

  # An arbitrary usable port for the loopback probe below.
  @probe_port 49_152

  @doc """
  Whether the document declares at least one redirect URI that is loopback
  under `mode` (`http://127.0.0.1/...` or `http://[::1]/...` under
  `:exact_allow_loopback_port`; those plus `http://localhost/...` under
  `:exact_allow_loopback_port_including_localhost`).

  This is how a CIMD client says "I am an installed app". CIMD has no
  `application_type` member — it inherits the dynamic-registration metadata
  registry by reference, and whether that carries OpenID Connect's
  `application_type` is an open question on the draft's own tracker — so the
  only native signal available is the shape of the URIs the document itself
  declares. Those are validated document content rather than a claimed
  attribute, which makes them the sounder thing to key on regardless.

  `mode` is the loopback matching mode the deployment resolved
  (`AttestoPhoenix.Config.native_app_loopback_matching/1`); the predicate must
  read the native signal with the same mode the match will use, or the two
  disagree about the same URI.
  """
  @spec loopback_redirect_uris?(map(), Attesto.RedirectURI.matching()) :: boolean()
  def loopback_redirect_uris?(metadata, mode \\ :exact_allow_loopback_port)

  def loopback_redirect_uris?(metadata, mode) when is_map(metadata) do
    # `Map.get/3` rather than `redirect_uris/1`: document validation guarantees
    # the key, but this is a predicate feeding a policy decision and must answer
    # "no" for a document that somehow lacks it rather than raising mid-request.
    metadata
    |> Map.get("redirect_uris", [])
    |> List.wrap()
    |> Enum.any?(&loopback_redirect_uri?(&1, mode))
  end

  def loopback_redirect_uris?(_metadata, _mode), do: false

  @doc """
  Whether `uri` is a loopback redirect URI under `mode` (RFC 8252 §7.3, plus
  the `localhost` name under
  `:exact_allow_loopback_port_including_localhost`).

  Delegates the decision to `Attesto.RedirectURI` so "what counts as loopback"
  has exactly one definition: a URI is loopback iff the matcher in `mode` would
  treat it as one. Under the default `:exact_allow_loopback_port`,
  `http://localhost/...` is deliberately not loopback (§8.3 — the literal IP is
  required), so a document declaring only `localhost` gets no port flexibility
  unless the deployment opted into the wider mode.
  """
  @spec loopback_redirect_uri?(term(), Attesto.RedirectURI.matching()) :: boolean()
  def loopback_redirect_uri?(uri, mode \\ :exact_allow_loopback_port)

  def loopback_redirect_uri?(uri, mode) when is_binary(uri) do
    # Ask the matcher rather than re-deciding: build a probe that differs from
    # `uri` ONLY in port and see whether matching under `mode` accepts it. If it
    # does, `uri` is loopback, because the port allowance is the only thing in
    # that mode that can bridge the difference. Nothing about which hosts count
    # as loopback is restated here, so the two cannot drift.
    #
    # The authority precondition is not part of that rule - it is what makes
    # the probe meaningful. A URI with no authority (`com.example.app:/cb`)
    # cannot carry a port, so the probe would come back byte-identical and
    # match EXACTLY, which says nothing about loopback.
    case URI.new(uri) do
      {:ok, %URI{host: host} = parsed} when is_binary(host) and host != "" ->
        probe = URI.to_string(%{parsed | port: probe_port(parsed)})

        probe != uri and Attesto.RedirectURI.registered?(probe, [uri], mode)

      _ ->
        false
    end
  end

  def loopback_redirect_uri?(_uri, _mode), do: false

  # A port in the range the §7.3 request side accepts (1..65535, so never 0)
  # and different from whatever this URI already has.
  defp probe_port(%URI{port: @probe_port}), do: @probe_port - 1
  defp probe_port(%URI{}), do: @probe_port
end
