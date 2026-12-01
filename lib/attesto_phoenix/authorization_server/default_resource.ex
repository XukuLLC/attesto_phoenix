defmodule AttestoPhoenix.AuthorizationServer.DefaultResource do
  @moduledoc """
  Chooses the RFC 8707 resources to bind when a request names none, as
  conn-free core.

  A client that never sends `resource` gets a token audienced to the
  configured `:audience`. A host with several protected resources, each
  requiring its own audience, can instead choose the resource itself through
  `resource_indicators: [default_resources_for: callback]` (see
  `AttestoPhoenix.Config`). Every endpoint that binds resources to a grant
  resolves the default here: the authorization endpoint, device authorization,
  and CIBA.

  The callback is consulted only when the request carries no `resource`. Its
  result is validated as RFC 8707 §2.1 indicators here; callers then authorize
  it against `AttestoPhoenix.Config.allowed_resources/2` exactly as they
  authorize a requested `resource` (RFC 8707 §2.2), so the callback cannot
  widen what a client may target.

  The callback runs on each resolution of a request, including a resumed or
  re-rendered interaction, so it should be deterministic: the consent binding
  includes the bound resources, and a different answer on resume refuses the
  request. It decides from the client-level effective scope, before the
  principal's `:authorize_subject_scope` narrowing; that callback and the
  token endpoint's `:authorize_scope` both see the bound resources. The
  default is not chosen again when a later policy narrows the scope (a
  three-argument `:authorize_scope` asked again with the default, or
  `:authorize_subject_scope`), so a policy that must not grant a resource
  without a particular scope should refuse or narrow for that resource itself;
  the bound set stays within the client's allowed resources either way. A client
  ID metadata document client is passed as its self-asserted metadata, so key
  the decision on its `client_id` URL. Grants that take `resource` on the
  token request (client credentials, token exchange, jwt-bearer) do not use
  the default.
  """

  alias Attesto.ResourceIndicator
  alias AttestoPhoenix.AuthorizationServer.ScopeAuthorization
  alias AttestoPhoenix.Config

  require Logger

  @doc """
  Resolve the resources for a request whose effective scope is known.

  `requested` is the request's validated `resource` list. When it is
  non-empty it is returned unchanged and the callback is not invoked. When it is
  empty, the host's default for `client` and `scope` is returned, validated
  as resource indicators; `[]` keeps the `:audience` default.
  """
  @spec resolve(Config.t(), term(), [String.t()], [String.t()]) ::
          {:ok, [String.t()]} | {:error, :invalid_target}
  def resolve(%Config{} = config, client, [], scope) when is_list(scope) do
    case Config.default_resources(config, client, scope) do
      [] ->
        {:ok, []}

      resources ->
        case ResourceIndicator.validate(resources) do
          {:ok, resources} ->
            {:ok, resources}

          {:error, :invalid_target} ->
            Logger.warning(
              "AttestoPhoenix :resource_indicators :default_resources_for returned an entry that is not an absolute resource URI"
            )

            {:error, :invalid_target}
        end
    end
  end

  def resolve(%Config{}, _client, requested, _scope) when is_list(requested), do: {:ok, requested}

  @doc """
  Resolve the resources for a request that binds the requested scope and
  leaves scope policy to the token endpoint (device authorization and CIBA).

  The default is chosen from the effective scope, so when a default applies
  the host's `:authorize_scope` policy runs first, as it does at the
  authorization endpoint, to fill in an omitted scope (RFC 6749 §3.3). A
  refusal from that policy is returned. The requested scope is still what the
  caller binds, and the token endpoint applies the policy again at redemption,
  so the callback's scope input may differ from the scope finally granted; the
  bound resources stay within the allowlist either way. Nothing runs when `requested` is non-empty or no
  `:default_resources_for` callback is configured.
  """
  @spec resolve_requested_scope(Config.t(), term(), [String.t()], [String.t()]) ::
          {:ok, [String.t()]} | {:error, :invalid_scope | :invalid_target}
  def resolve_requested_scope(%Config{} = config, client, [], requested_scope) when is_list(requested_scope) do
    if Config.default_resources_configured?(config) do
      with {:ok, scope} <- ScopeAuthorization.authorize(config, client, requested_scope, []) do
        resolve(config, client, [], scope)
      end
    else
      {:ok, []}
    end
  end

  def resolve_requested_scope(%Config{}, _client, requested, _requested_scope) when is_list(requested),
    do: {:ok, requested}
end
