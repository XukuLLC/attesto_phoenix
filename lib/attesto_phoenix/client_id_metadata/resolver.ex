defmodule AttestoPhoenix.ClientIdMetadata.Resolver do
  @moduledoc """
  Resolves a Client ID Metadata Document URL into a client - CIMD
  (`draft-ietf-oauth-client-id-metadata-document-03`, IETF OAuth WG).

  CIMD lets a client identify itself with no prior registration by using an
  HTTPS URL as its `client_id`; the authorization server dereferences that URL
  to a JSON client metadata document and uses it as the client. This module is
  the orchestrator that turns a presented CIMD `client_id` into the normalized
  client map attesto's resolution expects, gluing together the four collaborators
  the rest of the feature provides:

    * `Attesto.ClientIdMetadata` - the pure, network-free URL grammar
      (`validate_client_id/1`) and document validation (`validate_document/2`);
    * `AttestoPhoenix.ClientIdMetadata.Cache` - remembers a *validated* document
      so not every authorization request reaches the network;
    * `AttestoPhoenix.ClientIdMetadata.Fetcher` - the single SSRF-guarded
      outbound `GET`;
    * `AttestoPhoenix.Config` - the host's `:client_id_metadata` options
      (fetcher, cache, size/timeout caps, cache-TTL bounds, host allow/block
      lists).

  ## Algorithm (`resolve/2`)

  Each step errors closed; later steps run only when every earlier one passed:

    1. **Grammar + confusion check (fail fast, no network).**
       `validate_client_id/1` rejects a non-CIMD `client_id` before any host
       check or socket, and refuses a `client_id` equal to this authorization
       server's own issuer identifier (draft §10.1 token confusion check).
       Failure -> `{:error, {:invalid_client_id, reason}}`.
    2. **Host policy.** The URL's host is screened against the configured
       `:blocked_hosts` (always refused) and, when set, `:allowed_hosts` (only
       these are permitted). A blocked or non-allowlisted host is refused
       *before* the cache or the network is consulted, so a policy change takes
       effect immediately. Failure -> `{:error, {:blocked_host, host}}`.
    3. **Cache.** `Cache.get/1` is consulted; a live (unexpired) entry is
       returned as the client without any fetch. The cache only ever holds a
       previously validated document, so a hit needs no re-validation.
    4. **Fetch.** On a miss the configured `:fetcher` performs the SSRF-guarded
       `GET`, honoring `:max_document_bytes`, `:request_timeout_ms`, and
       `:allow_loopback`. Any transport failure, non-`200`, redirect, non-JSON
       content type, or oversize body is an `{:error, _}` and is **never**
       cached (draft §6 / §6.2 / RFC 9111).
    5. **Decode + validate.** The body is JSON-decoded and handed to
       `validate_document/2`, which enforces the `client_id` match, the
       no-symmetric-secret rules, auth-method consistency, and `jwks` /
       `jwks_uri` rules, and normalizes the document into the client shape. A
       `grant_types` entry that is an empty string is refused as
       `:invalid_metadata` as well. A malformed JSON body or an invalid
       document is a terminal failure (`draft §6.1`) and is **never** cached.
    6. **Cache + return.** Only after validation succeeds is the document stored
       via `Cache.put/3`, with an `expires_at` derived from the response's
       shared-cache `Cache-Control: s-maxage` / `max-age` / `Expires`
       freshness directives clamped to the configured `:cache_ttl_bounds`
       (RFC 9111). `private`, `no-store`, and `no-cache` responses are not
       stored. Previously cached valid metadata is never overwritten on
       transient failures (draft §6.1). The normalized client map is returned.

  The returned client is shaped identically to a host `:load_client` result, so
  downstream resolution (scopes, redirect-URI match, JARM, DPoP) needs no
  CIMD-specific handling.
  """

  alias Attesto.ClientIdMetadata
  alias AttestoPhoenix.ClientIdMetadata, as: PhoenixClientIdMetadata
  alias AttestoPhoenix.ClientIdMetadata.{Cache, FlowControl, HostPolicy}
  alias AttestoPhoenix.Config

  require Logger

  @max_client_id_bytes 2_048

  @cache_read_warning "AttestoPhoenix CIMD cache failed; fetching fresh client metadata"
  @cache_write_warning "AttestoPhoenix CIMD cache failed; fresh client metadata was not cached"

  @typedoc """
  A reason `resolve/2` refused to produce a client. `:invalid_client_id` and
  `:blocked_host` are local policy failures (no network); `{:fetch, reason}`
  wraps a fetcher error; `:invalid_json` is an undecodable body; and a bare
  `t:Attesto.ClientIdMetadata.document_error/0` is a validation failure.
  """
  @type error ::
          {:invalid_client_id, ClientIdMetadata.url_error() | :too_long | :issuer_confusion}
          | {:blocked_host, String.t()}
          | {:fetch, term()}
          | :invalid_json
          | ClientIdMetadata.document_error()

  @transient_fetch_reasons [
    :fetch_timeout,
    :concurrency_limit,
    :rate_limit,
    :flow_capacity,
    :failure_backoff,
    :singleflight_limit,
    :flow_control_unavailable,
    :fetch_failed,
    :unresolvable
  ]

  @doc """
  Returns `true` when `error` is a transient discovery failure (`draft §6.1`),
  such as a network timeout, transport failure, rate-limit backoff, or 5xx/408/
  429 upstream status, rather than a terminal failure (malformed JSON, document
  validation failure, policy refusal, redirect, or permanent client HTTP error).
  """
  @spec transient_error?(error()) :: boolean()
  def transient_error?({:fetch, {:status, status}}) when is_integer(status) do
    status >= 500 or status in [408, 429]
  end

  def transient_error?({:fetch, {:transport, _reason}}), do: true
  def transient_error?({:fetch, reason}) when reason in @transient_fetch_reasons, do: true
  def transient_error?(_error), do: false

  @doc """
  Resolve a CIMD `client_id` URL into a normalized client map.

  Runs the algorithm documented on this module against the host's
  `:client_id_metadata` configuration in `config`. Returns `{:ok, client}` for a
  freshly fetched-and-validated document (now cached) or a live cache hit, or
  `{:error, reason}` for any local-policy, fetch, decode, or validation failure -
  none of which are ever cached.
  """
  @spec resolve(String.t(), Config.t()) :: {:ok, map()} | {:error, error()}
  def resolve(client_id, %Config{} = config) when is_binary(client_id) do
    Config.with_request_config(config, fn -> do_resolve(client_id, config) end)
  end

  defp do_resolve(client_id, %Config{} = config) do
    opts = Config.client_id_metadata(config)

    with {:ok, uri} <- validate_client_id(client_id, config),
         :ok <- check_host(uri.host, opts) do
      resolve_cached(client_id, opts)
    end
  end

  defp validate_client_id(client_id, %Config{issuer: issuer}) do
    cond do
      client_id == issuer ->
        {:error, {:invalid_client_id, :issuer_confusion}}

      byte_size(client_id) > @max_client_id_bytes ->
        {:error, {:invalid_client_id, :too_long}}

      true ->
        case ClientIdMetadata.validate_client_id(client_id) do
          {:ok, uri} -> {:ok, uri}
          {:error, reason} -> {:error, {:invalid_client_id, reason}}
        end
    end
  end

  # Host allow/block policy (Config §9). `:blocked_hosts` always refuses;
  # `:allowed_hosts`, when a list, is an allowlist (only those hosts pass). A
  # `nil` allowlist means "any public host" (the fetcher's SSRF guard still
  # applies). Checked before the cache and the network so policy is authoritative.
  defp check_host(host, opts) do
    case HostPolicy.check(host, opts) do
      :ok -> :ok
      {:error, :blocked_host} -> {:error, {:blocked_host, host}}
    end
  end

  # Cache short-circuit: a live entry is the client. The shipped caches hold
  # validated documents, but a custom backend can violate that contract; run
  # the same pure validation at this boundary so malformed hits are observable
  # and cannot bypass document policy.
  defp resolve_cached(client_id, opts) do
    cache = Keyword.fetch!(opts, :cache)

    case cache_get(cache, client_id) do
      {:ok, metadata} -> {:ok, metadata}
      :miss -> fetch_with_admission(client_id, opts)
    end
  end

  defp fetch_with_admission(client_id, opts) do
    {:ok, host} = client_id |> URI.parse() |> Map.fetch!(:host) |> HostPolicy.canonicalize()
    scope = {Keyword.fetch!(opts, :fetcher), Keyword.fetch!(opts, :cache), opts}

    FlowControl.run(host, client_id, scope, opts, fn -> fetch_and_validate(client_id, opts) end)
  end

  defp cache_get(cache, client_id) do
    case cache.get(client_id) do
      {:ok, metadata} when is_map(metadata) -> validate_cached_metadata(client_id, metadata)
      :miss -> :miss
      _fault -> warn_cache_read_fault()
    end
  rescue
    _exception -> warn_cache_read_fault()
  catch
    _kind, _reason -> warn_cache_read_fault()
  end

  defp validate_cached_metadata(client_id, metadata) do
    case validate_document(client_id, metadata) do
      {:ok, normalized} -> {:ok, normalized}
      {:error, _reason} -> warn_cache_read_fault()
    end
  end

  # RFC 7591 §2: `grant_types` is an array of grant type strings. The core
  # validation accepts any string array; an empty string names no grant type,
  # and the token endpoint's per-client grant check treats such a list as a
  # broken registration. Refuse the document here so the client is rejected as
  # invalid at every endpoint instead.
  defp validate_document(client_id, doc) do
    doc =
      case doc do
        %{"jwks" => keys} -> %{doc | "jwks" => PhoenixClientIdMetadata.drop_non_jwk_entries(keys)}
        _ -> doc
      end

    with {:ok, metadata} <- ClientIdMetadata.validate_document(client_id, doc) do
      if Enum.all?(Map.get(metadata, "grant_types", []), &(&1 != "")),
        do: {:ok, metadata},
        else: {:error, :invalid_metadata}
    end
  end

  # Miss path: SSRF-guarded fetch, decode, validate, then (only on success)
  # cache. An error at any sub-step is returned as-is and never cached
  # (draft §6 / RFC 9111).
  defp fetch_and_validate(client_id, opts) do
    fetcher = Keyword.fetch!(opts, :fetcher)

    with {:ok, %{body: body, cache_control: cache_control}} <- fetch(fetcher, client_id, opts),
         {:ok, doc} <- decode(body),
         {:ok, metadata} <- validate_document(client_id, doc) do
      metadata = Cache.metadata_only(metadata)
      cache_put(client_id, metadata, cache_control, opts)
      {:ok, metadata}
    end
  end

  defp fetch(fetcher, client_id, opts) do
    fetch_opts = [
      max_document_bytes: Keyword.fetch!(opts, :max_document_bytes),
      request_timeout_ms: Keyword.fetch!(opts, :request_timeout_ms),
      allow_loopback: Keyword.fetch!(opts, :allow_loopback)
    ]

    case fetcher.fetch(client_id, fetch_opts) do
      {:ok, result} -> {:ok, result}
      {:error, reason} -> {:error, {:fetch, reason}}
    end
  end

  defp decode(body) do
    case Attesto.StrictJSON.decode(body) do
      {:ok, doc} when is_map(doc) -> {:ok, doc}
      _other -> {:error, :invalid_json}
    end
  end

  defp cache_put(client_id, metadata, cache_control, opts) do
    case cache_freshness(cache_control, opts) do
      {ttl, expires_at} when ttl > 0 ->
        cache = Keyword.fetch!(opts, :cache)

        case cache.put(client_id, metadata, expires_at) do
          :ok -> :ok
          _fault -> warn_cache_write_fault()
        end

      _stale ->
        :ok
    end
  rescue
    _exception -> warn_cache_write_fault()
  catch
    _kind, _reason -> warn_cache_write_fault()
  end

  defp warn_cache_read_fault do
    Logger.warning(@cache_read_warning)
    :miss
  end

  defp warn_cache_write_fault do
    Logger.warning(@cache_write_warning)
    :ok
  end

  @doc false
  def key_cache_expires_at(cache_control, opts) do
    {_ttl, expires_at} = cache_freshness(cache_control, opts)
    expires_at
  end

  # Explicit origin freshness is an upper bound, never raised to the configured
  # heuristic minimum. RFC 9111 sections 4.2.1 and 4.2.3 require subtracting the
  # response's age before storing either documents or their verification keys.
  defp cache_freshness(cache_control, opts) do
    {minimum, maximum} = Keyword.fetch!(opts, :cache_ttl_bounds)
    now = Keyword.get(opts, :clock, &DateTime.utc_now/0).()
    received_at = response_received_at(cache_control, now)

    remaining_ms =
      cache_control
      |> freshness_lifetime_ms(received_at, minimum)
      |> Kernel.-(response_age_ms(cache_control, received_at, now))
      |> Kernel.max(0)
      |> Kernel.min(maximum * 1000)

    {remaining_ms, DateTime.add(now, remaining_ms, :millisecond)}
  end

  defp freshness_lifetime_ms(cache_control, received_at, minimum) do
    cond do
      Keyword.get(cache_control, :no_store, false) -> 0
      Keyword.get(cache_control, :no_cache, false) -> 0
      Keyword.get(cache_control, :private, false) -> 0
      Keyword.has_key?(cache_control, :s_maxage) -> delta_seconds_ms(cache_control[:s_maxage])
      is_integer(cache_control[:max_age]) -> cache_control[:max_age] * 1000
      is_binary(cache_control[:expires]) -> expires_ttl_ms(cache_control, received_at)
      true -> minimum * 1000
    end
  end

  defp delta_seconds_ms(value) when is_integer(value) and value >= 0, do: value * 1000
  defp delta_seconds_ms(_value), do: 0

  defp expires_ttl_ms(cache_control, received_at) do
    case parse_http_date(cache_control[:expires]) do
      {:ok, %DateTime{} = expires} -> DateTime.diff(expires, response_date(cache_control, received_at), :millisecond)
      :error -> 0
    end
  end

  defp response_age_ms(cache_control, received_at, now) do
    age = nonnegative_integer(cache_control[:age]) * 1000
    delay = nonnegative_integer(cache_control[:response_delay_ms])
    apparent_age = max(0, DateTime.diff(received_at, response_date(cache_control, received_at), :millisecond))
    resident_age = max(0, DateTime.diff(now, received_at, :millisecond))
    max(age + delay, apparent_age) + resident_age
  end

  defp nonnegative_integer(value) when is_integer(value) and value >= 0, do: value
  defp nonnegative_integer(_value), do: 0

  defp response_received_at(cache_control, now) do
    case cache_control[:received_at] do
      %DateTime{} = received_at -> received_at
      _ -> now
    end
  end

  defp response_date(cache_control, now) do
    case parse_http_date(cache_control[:date]) do
      {:ok, date} -> date
      :error -> now
    end
  end

  defp parse_http_date(value) when is_binary(value) do
    case parse_rfc1123(value) do
      {:ok, datetime, _offset} -> {:ok, datetime}
      _ -> :error
    end
  end

  defp parse_http_date(_value), do: :error

  @rfc1123 ~r/^\w{3}, (\d{2}) (\w{3}) (\d{4}) (\d{2}:\d{2}:\d{2}) GMT$/

  @months ~w(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)

  # RFC 9110 §5.6.7 / RFC 1123: "Sun, 06 Nov 1994 08:49:37 GMT". Reformat into
  # the RFC 3339 form `DateTime.from_iso8601/1` parses, in UTC (CIMD origins
  # serve GMT/UTC dates per HTTP-date).
  defp parse_rfc1123(value) do
    case Regex.run(@rfc1123, value) do
      [_match, day, mon, year, time] ->
        with {:ok, month} <- month_number(mon) do
          DateTime.from_iso8601("#{year}-#{month}-#{day}T#{time}Z")
        end

      _other ->
        :error
    end
  end

  defp month_number(name) do
    case Enum.find_index(@months, &(&1 == name)) do
      nil -> :error
      index -> {:ok, index |> Kernel.+(1) |> Integer.to_string() |> String.pad_leading(2, "0")}
    end
  end
end
