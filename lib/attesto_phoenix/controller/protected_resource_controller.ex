defmodule AttestoPhoenix.Controller.ProtectedResourceController do
  @moduledoc """
  RFC 9728 - OAuth 2.0 Protected Resource Metadata endpoint.

  Serves the protected-resource metadata document at
  `/.well-known/oauth-protected-resource` (RFC 9728 §3) so that a client - or
  an authorization server acting on its behalf - can discover, from the
  resource identifier alone, which authorization server(s) issue tokens for
  this resource, the scopes it recognises, and how it expects bearer tokens to
  be presented. This is the resource-server analogue of the RFC 8414
  authorization-server metadata `DiscoveryController` serves, and the discovery
  half of the RFC 9728 §5.1 `WWW-Authenticate: Bearer ..., resource_metadata`
  challenge `AttestoPhoenix.Plug.Authenticate` emits on a 401: the challenge
  points a client here, and this endpoint answers.

  The document is assembled by `Attesto.ProtectedResourceMetadata.metadata/2`;
  this controller contributes transport concerns only and adds no policy of its
  own. The members are derived from the protocol and host configuration the
  rest of the server already carries:

    * `resource` (RFC 9728 §2, REQUIRED) - the resource identifier, the core
      builder's default: the access-token `audience` a resource server
      validates is exactly its resource identifier.
    * `authorization_servers` - this server's `issuer`. An OAuth deployment
      that is both the authorization server and the protected resource issues
      its own tokens, so the issuer is the authorization server for this
      resource; a client that reads this document then fetches that issuer's
      RFC 8414 metadata to run the flow.
    * `scopes_supported` - the host's independent
      `:protected_resource_scopes_supported` catalog. Its compatibility
      fallback is the raw `:scopes_supported` input, so an `openid` scope added
      to authorization-server metadata is not copied into resource metadata.
    * `bearer_methods_supported` - the host's `:bearer_methods_supported`
      (`AttestoPhoenix.Config`), the RFC 6750 token-presentation methods the
      resource server accepts. Defaults to `["header"]`, matching
      `AttestoPhoenix.Plug.Authenticate`; add `"body"` only when the resource
      server intentionally accepts RFC 6750 §2.2 form-body `access_token`
      credentials.
    * `dpop_bound_access_tokens_required` and
      `dpop_signing_alg_values_supported` - published when the same
      configuration requires DPoP-bound access tokens server-wide. The
      accepted algorithms come from the proof-verification policy.
    * `tls_client_certificate_bound_access_tokens` - published when mTLS-bound
      access tokens are enabled, except when the server-wide DPoP requirement
      makes DPoP the sole access-token sender constraint.

  The response carries no secrets and is identical for every caller, so it is
  served unauthenticated, and RFC 9728 §3.1 permits caching, so a public,
  cacheable `Cache-Control` header is set.

  ## Wiring

  Like the other metadata endpoints, the host pipeline must place the
  `AttestoPhoenix.Config` under `conn.private[:attesto_phoenix_config]` and the
  derived `Attesto.Config` under `conn.private[:attesto_protocol_config]`. Both
  are required; a missing value raises rather than serving a partial document,
  because a document that omits `authorization_servers` or `resource` would
  misdirect a client.

  ## The path-inserted form (RFC 9728 §3.1)

  The same action also serves the path-inserted well-known URI
  (`/.well-known/oauth-protected-resource/mcp`) that
  `AttestoPhoenix.Router.attesto_routes/1` mounts for
  `:protected_resource_paths`. That route stages the inserted resource path
  under `conn.private[:attesto_prm_inserted_path]`, and this controller then
  enforces RFC 9728 §3.3: the served `resource` member must equal the
  identifier the URI is derived from, so a configured resource identifier
  whose path disagrees with the mounted path raises (fail closed at first
  request) instead of serving a document a conformant client is required to
  reject.
  """

  use AttestoPhoenix.Controller, formats: [:json]

  alias Attesto.ProtectedResourceMetadata
  alias AttestoPhoenix.Config
  alias AttestoPhoenix.Controller.MetadataSupport

  # RFC 9728 §3.1: the metadata document is static for a given resource
  # configuration, so it may be cached by clients and intermediaries. One hour
  # mirrors the RFC 8414 discovery document's cache window.
  @cache_max_age_seconds 3600

  @doc """
  Render the RFC 9728 protected-resource metadata document as JSON.

  Fails closed with `ArgumentError` when either required configuration value is
  absent from `conn.private`, since serving a document that omits required
  members would misdirect clients.
  """
  @spec show(Plug.Conn.t(), map()) :: Plug.Conn.t()
  def show(conn, _params) do
    config = Config.resolve!(conn)
    protocol_config = MetadataSupport.protocol_config!(conn, __MODULE__)

    metadata = ProtectedResourceMetadata.metadata(protocol_config, metadata_opts(config))
    ensure_inserted_path_consistency!(conn, metadata)

    conn
    |> MetadataSupport.put_public_cache(@cache_max_age_seconds)
    |> json(metadata)
  end

  # RFC 9728 §3.3: a client MUST verify that the `resource` member of the
  # retrieved document is identical to the resource identifier it derived the
  # well-known URI from. A path-inserted document (RFC 9728 §3.1, mounted via
  # `attesto_routes(protected_resource_paths: [...])`, which stages the
  # inserted path here) served at `/.well-known/oauth-protected-resource<p>`
  # is derived from `<origin><p>`, so the served `resource` must carry exactly
  # that path. A mismatch means the host mounted a path that disagrees with the
  # configured resource identifier - serving the document anyway would hand a
  # conformant client a response it is REQUIRED to reject, so this fails closed
  # at first request instead, naming both values.
  @inserted_path_key :attesto_prm_inserted_path

  @spec ensure_inserted_path_consistency!(Plug.Conn.t(), map()) :: :ok
  defp ensure_inserted_path_consistency!(conn, metadata) do
    case conn.private do
      %{@inserted_path_key => inserted_path} ->
        resource = Map.fetch!(metadata, "resource")

        if URI.parse(resource).path == inserted_path do
          :ok
        else
          raise "#{inspect(__MODULE__)}: the path-inserted protected-resource metadata URI " <>
                  "was mounted for the resource path #{inspect(inserted_path)} " <>
                  "(protected_resource_paths), but the configured resource identifier is " <>
                  "#{inspect(resource)} (path #{inspect(URI.parse(resource).path)}). " <>
                  "RFC 9728 §3.3 requires the served `resource` to equal the identifier the " <>
                  "well-known URI is derived from, so this document would be rejected by a " <>
                  "conformant client. Align the mounted path with the resource identifier " <>
                  "(the access-token audience) or drop the option."
        end

      _ ->
        :ok
    end
  end

  # Source RFC 9728 host members from the resource-specific configuration.
  # The protected resource owns a distinct catalog: enabling OIDC on the
  # authorization server must never inject identity scopes into this document.
  defp metadata_opts(%Config{} = config) do
    [
      authorization_servers: [config.issuer],
      scopes_supported: config |> Config.protected_resource_scopes_supported() |> presence(),
      # RFC 9728 §2 `bearer_methods_supported`: the RFC 6750 token-presentation
      # methods the resource server accepts, from `AttestoPhoenix.Config`
      # `:bearer_methods_supported` (default `["header"]`, matching
      # `AttestoPhoenix.Plug.Authenticate`).
      bearer_methods_supported: bearer_methods_supported(config),
      dpop_bound_access_tokens_required: dpop_required(config),
      dpop_signing_alg_values_supported: dpop_signing_algs(config),
      tls_client_certificate_bound_access_tokens: mtls_bound_tokens(config)
    ]
  end

  defp dpop_required(%Config{dpop_bound_access_tokens_required: true}), do: true
  defp dpop_required(%Config{}), do: nil

  defp bearer_methods_supported(%Config{dpop_bound_access_tokens_required: true}), do: []
  defp bearer_methods_supported(%Config{} = config), do: config.bearer_methods_supported

  defp dpop_signing_algs(%Config{dpop_bound_access_tokens_required: true} = config) do
    Attesto.DPoP.allowed_algs(post_quantum: config.post_quantum_signatures)
  end

  defp dpop_signing_algs(%Config{}), do: nil

  defp mtls_bound_tokens(%Config{dpop_bound_access_tokens_required: true}), do: nil
  defp mtls_bound_tokens(%Config{mtls_enabled: true}), do: true
  defp mtls_bound_tokens(%Config{}), do: nil

  defp presence([]), do: nil
  defp presence(list) when is_list(list), do: list
end
