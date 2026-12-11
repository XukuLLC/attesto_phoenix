defmodule AttestoPhoenix.Controller.EndSessionController do
  @moduledoc """
  End-session endpoint (OpenID Connect RP-Initiated Logout 1.0 §2 +
  Back-Channel Logout 1.0 + Front-Channel Logout 1.0).

  Where a Relying Party sends the End-User's browser to log out. This
  controller owns the protocol — it verifies the `id_token_hint`, validates the
  `post_logout_redirect_uri` against the RP's registered set, fans a
  `logout_token` out to every other RP holding the session, renders each
  front-channel RP's `frontchannel_logout_uri` in an iframe, and either
  redirects to the validated return URI or hands off to the host's logged-out
  page — while the host owns the browser session and the HTML through two
  callbacks:

    * `:terminate_session` (REQUIRED when logout is enabled) —
      `(conn, context -> {:ok, conn} | {:ok, conn, session} | {:halt, conn})`.
      Clears the host's browser login session. `context` is `%{subject, sid,
      client_id, hint}` carrying the `id_token_hint`'s values (any may be nil)
      and `hint`, which is `:verified`, `:absent` or `:invalid`. For a client
      with a pairwise subject type, `subject` is the pairwise identifier from
      the hint, not the host's own; match the session by `sid`. The host is
      the authority on the session:

        * `{:ok, conn}` — the current session was cleared; run front-channel
          logout only (no back-channel fan-out).
        * `{:ok, conn, %{sid: ..., subject: ...}}` — the current session was
          cleared; fan out a `logout_token` to the RPs of **this**
          host-confirmed session. The fan-out scope comes from here, NOT from
          the request's `id_token_hint`, so a replayed or stolen ID Token cannot
          force-log-out an arbitrary session.
        * `{:halt, conn}` — the host has taken over the response entirely (e.g.
          to render a logout-confirmation step); nothing further runs.

    * `:render_logged_out` (optional) — `(conn, context -> conn)`. Renders the
      "you are now logged out" page when the request asked for no
      `post_logout_redirect_uri`. A minimal 200 is sent when unset.

  POST parameters must arrive in the body: a non-empty query string is refused
  with HTTP 400 before session termination; an empty `?` is accepted. GET
  continues to read query parameters.

  ## Host responsibility: session binding + CSRF (REQUIRED)

  RP-Initiated Logout is a state-changing action reachable by GET (the RP
  redirects the browser here). The `id_token_hint` is **not** an authenticator —
  it is signed by the OP and any party that holds a copy (a malicious RP, a
  leaked token) can present it. The library therefore makes the host the session
  authority: `:terminate_session` MUST verify that the request corresponds to
  the **current** OP browser session (its cookie) before clearing it and before
  returning an `{:ok, conn, session}` that drives back-channel fan-out. A host
  that wants an explicit confirmation step returns `{:halt, conn}` and renders
  its own page. The controller additionally requires HTTPS. Without this
  binding, `/end_session` is a logout-CSRF / forced-logout primitive.

  ## An `id_token_hint` that fails verification

  By default (`on_invalid_id_token_hint: :reject`) such a request is answered
  `400` before `:terminate_session` runs. With
  `on_invalid_id_token_hint: :terminate_session` the callback runs with
  `%{subject: nil, sid: nil, client_id: nil, hint: :invalid}`, so the host can
  ask the End-User whether to log out, which RP-Initiated Logout §2 requires
  when a hint is missing or does not match the current session. Nothing from
  the failed hint is used and `post_logout_redirect_uri` is never honored for
  the request (§4), whatever the callback returns.

  ## Redirect safety

  A `post_logout_redirect_uri` is honored only when it **exactly** matches one
  the client registered (RP-Initiated Logout §2/§3); the RP is identified from
  the verified `id_token_hint`'s `aud` (or the `client_id` parameter). A request
  that names an unregistered URI — or supplies one with no way to identify the
  client — is refused before any session is touched, so the endpoint cannot be
  turned into an open redirector.

  Every non-redirecting error goes through the optional
  `:render_end_session_error` two-argument callback with the conn and an
  `AttestoPhoenix.OAuthError`. Only the library's code, description, and status
  are copied into the error; request parameters remain untrusted on the conn.
  Without the callback, the existing HTML page or JSON body is rendered.
  This hook is separate from authorization error rendering so the host can
  provide logout-specific guidance (RP-Initiated Logout §4).

  ## Back-Channel Logout (Back-Channel Logout 1.0 §2.5)

  When `:terminate_session` returns a confirmed session, the OP atomically
  leases that session's recorded `(sid|subject)` rows and POSTs a signed
  `logout_token` to each RP's `backchannel_logout_uri` (recorded at mint time,
  see `Attesto.LogoutSessionStore`). Concurrent logouts cannot lease the same
  row. Successful handoffs acknowledge and delete their rows; failed work is
  released for retry after bounded exponential backoff, while a worker crash
  becomes retryable after the bounded lease expires. Delivery runs through a task supervisor and fans out
  a session's targets concurrently, so a slow or failing RP does not delay the
  user's logout or another RP's notification. Requires a
  `:logout_session_store`; without one, only RP-Initiated logout runs.

  ## Front-Channel Logout (Front-Channel Logout 1.0 §3)

  The same atomically-leased rows also drive front-channel logout: for every RP
  in the session that registered a `frontchannel_logout_uri`, a browser caller
  (`Accept: text/html`) gets a logout page embedding each URI in a hidden
  iframe — with `iss` and `sid` query parameters whenever the session's `sid`
  is known (see `Attesto.FrontChannelLogout`) — before the flow completes. When
  the request carried a validated `post_logout_redirect_uri`, the page
  continues there via JavaScript once the iframes have loaded (bounded by a
  short timeout, with a meta-refresh and a visible link as fallbacks) so the
  RP-Initiated redirect still happens; with no return URI the page itself is
  the logged-out page. Front-channel delivery is inherently best-effort (the
  browser loads the iframes); a non-browser caller cannot run iframes, so
  front-channel targets are skipped (logged) and the response is unchanged.

  ## Session Management (Session Management 1.0 §3.2)

  When Session Management is enabled, a completed logout also expires the
  JavaScript-readable OP browser-state cookie, so an RP polling the
  `check_session_iframe` observes `changed`.
  """

  use AttestoPhoenix.Controller, cors: false, formats: [:html, :json]

  alias Attesto.EndSession
  alias Attesto.FrontChannelLogout
  alias AttestoPhoenix.BackChannelLogout.Delivery
  alias AttestoPhoenix.{BrowserState, Callback, Config, HTTPAccept}
  alias AttestoPhoenix.Controller.ErrorRender

  require Logger

  # Front-Channel Logout 1.0 §3: the logout page waits for the RP iframes to
  # load before continuing to the post-logout redirect. The JS continues as
  # soon as every iframe fired `load`, capped by this timeout so an unreachable
  # RP can never stall the user's logout; the meta-refresh is the no-JS fallback.
  @front_channel_timeout_ms 5_000
  @front_channel_meta_refresh_seconds 7

  @spec end_session(Plug.Conn.t(), map()) :: Plug.Conn.t()
  def end_session(conn, params) do
    config = Config.resolve!(conn)

    with :ok <- require_enabled(config),
         :ok <- require_https(conn, config, {:error, 400, error_body("TLS required")}),
         {:ok, request} <- parse(config, params),
         {:ok, redirect} <- confirm_redirect(config, request) do
      logout(conn, config, request, redirect)
    else
      {:error, status, body} -> render_error(conn, config, status, body)
    end
  end

  # ── pipeline steps ───────────────────────────────────────────────────────

  defp require_enabled(config) do
    if Config.logout_enabled?(config), do: :ok, else: {:error, 404, %{error: "not_found"}}
  end

  defp parse(config, params) do
    on_invalid_hint =
      case config.on_invalid_id_token_hint do
        :reject -> :reject
        :terminate_session -> :discard
      end

    case EndSession.parse(Config.to_attesto_config(config), params, on_invalid_hint: on_invalid_hint) do
      {:ok, request} ->
        {:ok, request}

      {:error, :invalid_id_token_hint} ->
        {:error, 400, error_body("invalid id_token_hint")}

      {:error, :client_id_mismatch} ->
        {:error, 400, error_body("client_id does not match id_token_hint")}
    end
  end

  # Load the RP's registered post-logout URIs (empty when the client could not
  # be identified) and validate the requested return URI against them.
  defp confirm_redirect(config, request) do
    registered = registered_post_logout_uris(config, request.client_id)

    case EndSession.confirm_redirect(request, registered) do
      {:ok, target} ->
        {:ok, target}

      {:error, :invalid_post_logout_redirect_uri} ->
        {:error, 400, error_body("invalid post_logout_redirect_uri")}
    end
  end

  defp registered_post_logout_uris(_config, nil), do: []

  defp registered_post_logout_uris(config, client_id) do
    case Config.client_store_load(config, client_id) do
      {:ok, client} -> Config.client_post_logout_redirect_uris(config, client)
      _ -> []
    end
  end

  # ── perform the logout ───────────────────────────────────────────────────

  defp logout(conn, config, request, redirect) do
    context = %{
      subject: request.subject,
      sid: request.sid,
      client_id: request.client_id,
      hint: request.id_token_hint
    }

    case terminate_session(conn, config, context) do
      {:error, status, body} ->
        render_error(conn, config, status, body)

      {:halt, conn} ->
        conn

      {:ok, conn, session} ->
        # The fan-out scope is the host-confirmed session, NOT the request's
        # id_token_hint — a replayed token cannot force-log-out another session.
        # The rows are leased atomically and drive BOTH notification channels.
        # Successful handoffs acknowledge their rows; failures are released
        # with bounded backoff, while a worker crash becomes retryable when the
        # lease expires.
        case lease_logout_targets(config, session) do
          {:ok, lease_id, targets} ->
            Delivery.start(config, session, lease_id, targets)

            response =
              conn
              |> expire_browser_state(config)
              |> finish(config, redirect, context, front_channel_uris(config, targets))

            settle_front_only(config, lease_id, conn, targets)
            response

          {:error, :store_unavailable} ->
            conn
            |> expire_browser_state(config)
            |> render_error(config, 503, %{
              error: "server_error",
              error_description: "logout notification delivery is temporarily unavailable"
            })
        end
    end
  end

  # Session Management 1.0 §3.2: the OP browser state changes on logout, so an
  # RP polling the check_session_iframe observes `changed`. A no-op unless the
  # host enabled Session Management.
  defp expire_browser_state(conn, config) do
    if Config.session_management_enabled?(config),
      do: BrowserState.expire(conn, config),
      else: conn
  end

  # The host is the session authority. A missing callback is fail-closed: a
  # logout endpoint that cannot clear the session must NOT report success, fan
  # out, or redirect — that would be a false-success logout.
  defp terminate_session(conn, config, context) do
    case config.terminate_session do
      nil ->
        Logger.error("end_session: no :terminate_session callback configured")

        {:error, 500, %{error: "server_error", error_description: "logout is not fully configured"}}

      callback ->
        case Callback.invoke(callback, [conn, context]) do
          {:halt, halted} -> {:halt, halted}
          {:ok, %Plug.Conn{} = updated, session} when is_map(session) -> {:ok, updated, session}
          {:ok, %Plug.Conn{} = updated} -> {:ok, updated, %{}}
          %Plug.Conn{} = updated -> {:ok, updated, %{}}
          _ -> {:error, 500, %{error: "server_error", error_description: "logout failed"}}
        end
    end
  end

  # With no front-channel RPs to notify, complete exactly as before: redirect
  # to the validated return URI or hand off to the host's logged-out page.
  defp finish(conn, config, redirect, context, []) do
    case redirect do
      target when is_binary(target) ->
        redirect(conn, external: target)

      :no_redirect ->
        case config.render_logged_out do
          nil -> render_logged_out_default(conn)
          callback -> Callback.invoke(callback, [conn, context])
        end
    end
  end

  # Front-Channel Logout 1.0 §3: a browser gets the iframe-rendering logout
  # page (which then continues the RP-Initiated flow itself). A non-browser
  # caller cannot run iframes, so the front-channel targets are skipped —
  # logged, since those RPs will not learn of the logout — and the response is
  # the plain completion.
  defp finish(conn, config, redirect, context, frame_uris) do
    if HTTPAccept.accepts?(get_req_header(conn, "accept"), "text/html") do
      render_front_channel_page(conn, redirect, frame_uris)
    else
      Logger.warning("front-channel logout skipped for non-browser caller: #{length(frame_uris)} RP(s) not notified")

      finish(conn, config, redirect, context, [])
    end
  end

  # ── Response rendering (content-negotiated) ──────────────────────────────

  # The end-session endpoint is browser-facing (RP-Initiated Logout §2: the RP
  # redirects the user agent here), so a browser (`Accept: text/html`) gets a
  # human-readable page and any other caller keeps the JSON body — mirroring the
  # authorization endpoint's direct-error handling.
  @doc false
  @spec render_validation_error(Plug.Conn.t(), Config.t() | nil, String.t()) :: Plug.Conn.t()
  def render_validation_error(conn, config, description) do
    body = error_body(description)

    case config do
      %Config{} -> render_error(conn, config, 400, body)
      nil -> render_error_default(conn, 400, body)
    end
  end

  defp render_error(conn, config, status, body) do
    case config.render_end_session_error do
      nil ->
        render_error_default(conn, status, body)

      callback ->
        error =
          AttestoPhoenix.OAuthError.new(
            String.to_existing_atom(body.error),
            Map.get(body, :error_description),
            status: status
          )

        ErrorRender.invoke_hook(
          conn,
          callback,
          error,
          &render_error_default(&1, status, body),
          "end-session error render callback did not send a response; rendering the built-in page"
        )
    end
  end

  defp render_error_default(conn, status, %{error_description: description} = body) do
    ErrorRender.negotiated(conn, status, error_html(description), body)
  end

  defp render_error_default(conn, status, body) do
    conn |> put_status(status) |> json(body)
  end

  defp render_logged_out_default(conn) do
    if HTTPAccept.accepts?(get_req_header(conn, "accept"), "text/html") do
      conn |> put_resp_content_type("text/html") |> send_resp(200, logged_out_html())
    else
      conn |> put_status(200) |> json(%{status: "logged_out"})
    end
  end

  # Front-Channel Logout 1.0 §3: render every front-channel RP's logout URI in
  # a hidden iframe, then complete the RP-Initiated flow. With a validated
  # return URI the page continues there once the iframes have loaded (JS,
  # capped by the timeout above), with a meta-refresh and a
  # visible link as no-JS fallbacks; with no return URI the page itself is the
  # logged-out page. The response is never cached: it is a one-shot
  # notification fan-out.
  defp render_front_channel_page(conn, redirect, frame_uris) do
    conn
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_content_type("text/html")
    |> send_resp(200, front_channel_html(redirect, frame_uris))
  end

  defp front_channel_html(redirect, frame_uris) do
    iframes =
      Enum.map_join(frame_uris, "\n    ", fn uri ->
        ~s(<iframe src="#{Plug.HTML.html_escape(uri)}" aria-hidden="true" tabindex="-1"></iframe>)
      end)

    {title, message} =
      case redirect do
        target when is_binary(target) -> {"Signing out…", "Completing sign-out…"}
        :no_redirect -> {"Signed out", "You are now signed out."}
      end

    """
    <!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>#{Plug.HTML.html_escape(title)}</title>
        #{meta_refresh(redirect)}
        <style>
          body { margin: 0; min-height: 100vh; display: grid; place-items: center;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background: #f7f8fa; color: #1f2933; }
          main { width: min(560px, calc(100vw - 32px)); padding: 32px;
            border: 1px solid #d8dee6; border-radius: 8px; background: white;
            box-shadow: 0 12px 32px rgba(15, 23, 42, 0.08); }
          h1 { margin: 0 0 12px; font-size: 24px; line-height: 1.2; }
          p { margin: 0; line-height: 1.5; }
          iframe { position: absolute; width: 0; height: 0; border: 0; visibility: hidden; }
        </style>
      </head>
      <body#{continue_attribute(redirect)}>
        <main>
          <h1>#{Plug.HTML.html_escape(title)}</h1>
          <p>#{Plug.HTML.html_escape(message)}</p>
          #{continue_link(redirect)}
        </main>
        #{iframes}
        #{continue_script(redirect)}
      </body>
    </html>
    """
  end

  # The continuation target rides in an HTML-escaped attribute (the browser
  # unescapes it before getAttribute returns), so the URL never lands inside a
  # script string where it could break out.
  defp continue_attribute(redirect) when is_binary(redirect),
    do: ~s( data-continue="#{Plug.HTML.html_escape(redirect)}")

  defp continue_attribute(:no_redirect), do: ""

  defp meta_refresh(redirect) when is_binary(redirect) do
    ~s(<meta http-equiv="refresh" content="#{@front_channel_meta_refresh_seconds};url=#{Plug.HTML.html_escape(redirect)}">)
  end

  defp meta_refresh(:no_redirect), do: ""

  defp continue_link(redirect) when is_binary(redirect) do
    ~s(<p><a href="#{Plug.HTML.html_escape(redirect)}">Continue</a></p>)
  end

  defp continue_link(:no_redirect), do: ""

  # Continue to the post-logout redirect once every iframe fired `load`, capped
  # by the timeout so an unreachable RP never stalls the user's logout.
  defp continue_script(redirect) when is_binary(redirect) do
    """
    <script>
      (function () {
        var frames = document.querySelectorAll("iframe");
        var remaining = frames.length;
        var continued = false;
        function go() {
          if (continued) { return; }
          continued = true;
          window.location.replace(document.body.getAttribute("data-continue"));
        }
        function loaded() {
          remaining -= 1;
          if (remaining <= 0) { setTimeout(go, 100); }
        }
        for (var i = 0; i < frames.length; i++) {
          frames[i].addEventListener("load", loaded);
        }
        setTimeout(go, #{@front_channel_timeout_ms});
      })();
    </script>
    """
  end

  defp continue_script(:no_redirect), do: ""

  defp error_html(description) do
    page("Logout error", ~s(<code>invalid_request</code>), Plug.HTML.html_escape(description))
  end

  defp logged_out_html do
    page("Signed out", "", "You are now signed out.")
  end

  defp page(title, badge, body_html) do
    """
    <!doctype html>
    <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>#{Plug.HTML.html_escape(title)}</title>
        <style>
          body { margin: 0; min-height: 100vh; display: grid; place-items: center;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
            background: #f7f8fa; color: #1f2933; }
          main { width: min(560px, calc(100vw - 32px)); padding: 32px;
            border: 1px solid #d8dee6; border-radius: 8px; background: white;
            box-shadow: 0 12px 32px rgba(15, 23, 42, 0.08); }
          h1 { margin: 0 0 12px; font-size: 24px; line-height: 1.2; }
          p { margin: 0; line-height: 1.5; }
          code { display: inline-block; margin-bottom: 16px; padding: 4px 8px;
            border-radius: 4px; background: #eef2f7; font-size: 14px; }
        </style>
      </head>
      <body>
        <main>
          #{badge}
          <h1>#{Plug.HTML.html_escape(title)}</h1>
          <p>#{body_html}</p>
        </main>
      </body>
    </html>
    """
  end

  # ── Logout fan-out (Back-Channel Logout 1.0 §2.5 + Front-Channel 1.0 §3) ──

  # Atomically lease the RP rows of the host-confirmed session. A second logout
  # cannot receive the same live lease, and an interrupted worker leaves rows
  # available once the short bounded lease expires.
  defp lease_logout_targets(config, session) do
    store = Config.logout_session_store(config)
    criteria = logout_criteria(session)

    if not is_nil(store) and map_size(criteria) > 0 do
      now = System.system_time(:second)
      lease_id = Attesto.Secret.generate(24)
      targets = store.lease_targets(criteria, lease_id, now, now + Delivery.lease_seconds())
      {:ok, lease_id, targets}
    else
      {:ok, nil, []}
    end
  rescue
    _exception ->
      logout_store_unavailable()
  catch
    _kind, _reason -> logout_store_unavailable()
  end

  defp logout_store_unavailable do
    Logger.error("logout session store lease failed; verify the Attesto Phoenix 4.2 migration is applied")

    {:error, :store_unavailable}
  end

  defp settle_front_only(_config, nil, _conn, _targets), do: :ok

  defp settle_front_only(config, lease_id, conn, targets) do
    delivery_ids =
      for target <- targets,
          is_nil(target.backchannel_logout_uri),
          is_binary(target.frontchannel_logout_uri),
          do: target.delivery_id

    if HTTPAccept.accepts?(get_req_header(conn, "accept"), "text/html") do
      Delivery.acknowledge(config, lease_id, delivery_ids)
    else
      Delivery.release(config, lease_id, delivery_ids)
    end
  end

  # The exact iframe URIs the logout page renders: each front-channel-capable
  # RP's registered frontchannel_logout_uri, with iss/sid appended whenever the
  # session's sid is known (Front-Channel Logout 1.0 §2 — both or neither).
  defp front_channel_uris(config, targets) do
    attesto_config = Config.to_attesto_config(config)

    for target <- targets, is_binary(target.frontchannel_logout_uri) do
      FrontChannelLogout.logout_uri(attesto_config, target.frontchannel_logout_uri, target.sid)
    end
  end

  # `:sid` scopes the fan-out to one session; `:subject` (no sid) to all of the
  # subject's sessions. A session map with neither identifies nothing.
  defp logout_criteria(%{sid: sid}) when is_binary(sid) and sid != "", do: %{sid: sid}
  defp logout_criteria(%{subject: sub}) when is_binary(sub) and sub != "", do: %{subject: sub}
  defp logout_criteria(_session), do: %{}

  defp error_body(description), do: %{error: "invalid_request", error_description: description}
end
