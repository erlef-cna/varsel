# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Layouts do
  @moduledoc """
  This module holds layouts and related functionality
  used by your application.
  """
  use VarselWeb, :html

  import VarselWeb.UserComponents, only: [avatar_disc: 1]

  @nav_user_load [:display_name, :avatar_url]

  @doc """
  What `site_nav/1` needs of the signed-in user.

  The router hands this to `load_from_session` so the nav's own fields arrive
  with the user rather than being loaded again on each render. Both are
  publicly readable, so no actor is needed to resolve them.
  """
  @spec nav_user_load() :: list(atom())
  def nav_user_load, do: @nav_user_load

  # Embed all files in layouts/* within this module.
  # The default root.html.heex file contains the HTML
  # skeleton of your application, namely HTML headers
  # and other static content.
  embed_templates "layouts/*"

  @doc """
  Whether the browser asked for this page past its cache, which is what a
  force-refresh does. The root layout marks the body with it, for scripts
  that drop what they remembered when the reader asks for a clean page.
  """
  @spec force_reload?(Plug.Conn.t()) :: boolean()
  def force_reload?(conn) do
    conn
    |> Plug.Conn.get_req_header("cache-control")
    |> Enum.any?(&String.contains?(&1, "no-cache"))
  end

  @doc """
  The page's canonical URL and the other formats it is served in, for the
  root layout's head. The canonical URL is `canonical_url` where a page names
  one, and otherwise the page's own path on the configured host, without its
  query. An error page names neither.
  """
  attr :conn, Plug.Conn, required: true
  attr :canonical_url, :string, default: nil

  attr :alternates, :list,
    default: [],
    doc: "maps of `href` and `type`, one per other format of the page"

  def head_links(%{conn: %{status: status}} = assigns) when status not in [nil, 200], do: ~H""

  def head_links(assigns) do
    assigns =
      assign_new(assigns, :canonical, fn ->
        assigns.canonical_url || VarselWeb.Endpoint.url() <> assigns.conn.request_path
      end)

    ~H"""
    <link rel="canonical" href={@canonical} />
    <link :for={alternate <- @alternates} rel="alternate" type={alternate.type} href={alternate.href} />
    """
  end

  @doc """
  The page chrome — nav, main, footer — wrapped around every page's content.

  It is a component rather than part of the root layout because the root
  layout renders once per HTTP request and is never re-rendered across a live
  redirect: a nav drawn there would keep highlighting whatever section the
  last full page load was in. Rendered here it re-renders with its caller, so
  passing the current path is enough to keep the highlight honest.

  ## Examples

      <Layouts.app flash={@flash} current_user={@current_user} current_path={~p"/cves"} socket={@socket}>
        <h1>Content</h1>
      </Layouts.app>

  """
  # Everything defaults: an error page renders through `render_errors` with no
  # controller assigns to draw on, and still deserves the same chrome.
  attr :flash, :map, default: %{}, doc: "the map of flash messages"
  attr :current_user, :any, default: nil, doc: "signed in with `nav_user_load/0` loaded"

  attr :current_path, :string,
    default: nil,
    doc: "the path being shown, which decides the active nav section"

  attr :socket, :any,
    default: nil,
    doc: "the caller's `@socket` or `@conn`; `live_render/3` mounts the notification bell with it."

  attr :system_messages, :list,
    default: [],
    doc: "the messages that show now, as `VarselWeb.SystemMessagesAssign` assigns them"

  slot :inner_block, required: true

  def app(assigns) do
    ~H"""
    <.site_nav current_user={@current_user} current_path={@current_path} socket={@socket} />
    <.system_messages messages={@system_messages} />
    <main class="flex-1">
      {render_slot(@inner_block)}
    </main>
    <.site_footer />
    <.dev_nav />

    <.flash_group flash={@flash} />
    """
  end

  @doc """
  The system messages, one strip each, under the site nav.

  A reader collapses a message longer than one line to its first line.
  `assets/js/system_messages.js` shows the collapse button and keeps a
  message collapsed across pages until the message changes.
  """
  attr :messages, :list, required: true, doc: "`Varsel.SystemMessages.SystemMessage` records"

  def system_messages(assigns) do
    ~H"""
    <div :if={@messages != []} id="system-messages">
      <div
        :for={message <- @messages}
        id={"system-message-#{message.id}"}
        class={["system-message", "system-message-#{message.kind}"]}
        role="note"
        aria-label={system_message_label(message.kind)}
        data-system-message={"#{message.id}@#{DateTime.to_unix(message.updated_at, :microsecond)}"}
      >
        <div class="container mx-auto px-4 sm:px-6 lg:px-8 max-w-6xl py-2 flex items-start gap-3 text-sm">
          <.icon
            name={system_message_icon(message.kind)}
            class="system-message-icon size-5 shrink-0 mt-0.5"
          />
          <.system_message_body body={message.body} />
          <button
            type="button"
            class="btn btn-ghost btn-xs btn-square shrink-0"
            aria-expanded="true"
            aria-label="Collapse or expand this message"
            data-system-message-toggle
            hidden
          >
            <.icon name="hero-chevron-up-micro" class="system-message-toggle-icon size-4" />
          </button>
        </div>
      </div>
    </div>
    """
  end

  attr :body, :string, required: true

  # `to_display_html/2` sanitizes its output.
  # sobelow_skip ["XSS.Raw"]
  defp system_message_body(assigns) do
    ~H"""
    <div class="system-message-body prose prose-sm max-w-none flex-1 min-w-0 [&>:first-child]:mt-0 [&>:last-child]:mb-0">
      {raw(Varsel.Cases.Markdown.to_display_html(@body, button: :dead))}
    </div>
    """
  end

  defp system_message_icon(:info), do: "hero-information-circle"
  defp system_message_icon(:warning), do: "hero-exclamation-triangle"
  defp system_message_icon(:alert), do: "hero-exclamation-circle"

  defp system_message_label(:info), do: "Notice"
  defp system_message_label(:warning), do: "Warning"
  defp system_message_label(:alert), do: "Alert"

  @doc """
  Shows the flash group with standard titles and content.

  ## Examples

      <.flash_group flash={@flash} />
  """
  attr :flash, :map, required: true, doc: "the map of flash messages"
  attr :id, :string, default: "flash-group", doc: "the optional id of flash container"

  def flash_group(assigns) do
    ~H"""
    <div id={@id} aria-live="polite">
      <.flash kind={:info} flash={@flash} />
      <.flash kind={:error} flash={@flash} />

      <.flash
        id="client-error"
        kind={:error}
        title={gettext("We can't find the internet")}
        phx-disconnected={show(".phx-client-error #client-error") |> JS.remove_attribute("hidden")}
        phx-connected={hide("#client-error") |> JS.set_attribute({"hidden", ""})}
        hidden
      >
        {gettext("Attempting to reconnect")}
        <.icon name="hero-arrow-path" class="ml-1 size-3 motion-safe:animate-spin" />
      </.flash>

      <.flash
        id="server-error"
        kind={:error}
        title={gettext("Something went wrong!")}
        phx-disconnected={show(".phx-server-error #server-error") |> JS.remove_attribute("hidden")}
        phx-connected={hide("#server-error") |> JS.set_attribute({"hidden", ""})}
        hidden
      >
        {gettext("Attempting to reconnect")}
        <.icon name="hero-arrow-path" class="ml-1 size-3 motion-safe:animate-spin" />
      </.flash>
    </div>
    """
  end

  eef_header_logo_path =
    Path.join([__DIR__, "..", "..", "..", "assets", "svg", "eef-header-logo.svg"])

  @eef_logo_svg File.read!(eef_header_logo_path)
  @external_resource eef_header_logo_path

  eef_footer_logo_path =
    Path.join([__DIR__, "..", "..", "..", "assets", "svg", "eef-footer-logo.svg"])

  @eef_footer_logo_svg File.read!(eef_footer_logo_path)
  @external_resource eef_footer_logo_path

  @doc """
  The EEF wordmark, read from `assets/svg/eef-header-logo.svg` at compile time
  and inlined so it inherits `currentColor` (white in the navy bands, brand
  navy elsewhere). Wrap in a sized element via `class`.

  The SVG's internal `clipPath` id is rewritten per instance so the logo can be
  rendered more than once on a page without producing duplicate DOM ids.
  """
  attr :class, :string, default: "h-6"
  attr :id, :string, default: "eef-logo", doc: "unique base for the internal clip id"
  attr :type, :atom, default: :header, values: [:header, :footer], doc: "which logo to render"

  def eef_logo(assigns) do
    logo =
      case assigns.type do
        :header -> @eef_logo_svg
        :footer -> @eef_footer_logo_svg
      end

    assigns = assign(assigns, :svg, {:safe, logo})

    ~H"""
    <span
      class={["eef-logo inline-flex items-center", "eef-logo-#{@type}", @class]}
      aria-label="Erlang Ecosystem Foundation"
      role="img"
    >
      {@svg}
    </span>
    """
  end

  @doc "Primary site navigation bar."
  attr :current_user, :any, default: nil, doc: "signed in with `nav_user_load/0` loaded"
  attr :current_path, :string, default: nil

  attr :socket, :any,
    default: nil,
    doc: "the caller's `@socket` or `@conn`; `live_render/3` mounts the notification bell with it."

  def site_nav(assigns) do
    ~H"""
    <header class="eef-band border-b border-white/10 sticky top-0 z-40">
      <nav class="container mx-auto px-4 sm:px-6 lg:px-8 max-w-6xl flex items-center gap-3 sm:gap-4 h-16">
        <span id="site-nav-gauge" class="priority-nav-gauge" phx-update="ignore"></span>
        <.link
          href={~p"/"}
          class="eef-band-plain flex items-center gap-3 shrink-0 text-white hover:opacity-80 transition-opacity"
        >
          <.eef_logo class="h-7" id="eef-logo-nav" />
          <span class="italic font-black text-white text-lg border-l border-white/20 pl-3">
            CNA
          </span>
        </.link>

        <ul class="priority-nav flex-1 min-w-0 flex items-center gap-1 text-sm text-white">
          <li class="shrink-0">
            <.nav_link href={~p"/cves"} current_path={@current_path}>CVEs</.nav_link>
          </li>
          <li class="shrink-0">
            <.nav_link href={~p"/common-weaknesses"} current_path={@current_path}>
              Weaknesses
            </.nav_link>
          </li>
          <li class="shrink-0 group relative">
            <button class="px-3 py-2 rounded hover:bg-white/10 transition-colors flex items-center gap-1">
              Documentation <.icon name="hero-chevron-down-micro" class="size-3.5" />
            </button>
            <div class="invisible opacity-0 group-hover:visible group-hover:opacity-100 transition-opacity absolute left-0 top-full pt-1 w-60">
              <ul class="bg-base-100 text-base-content rounded-box shadow-lg border border-base-300 p-2 space-y-0.5">
                <li :for={{label, path} <- doc_links()}>
                  <.link
                    href={path}
                    class="block px-3 py-1.5 rounded hover:bg-base-200 transition-colors"
                  >
                    {label}
                  </.link>
                </li>
              </ul>
            </div>
          </li>
          <li :if={Varsel.Cases.can_list_cases?(@current_user)} class="shrink-0">
            <.nav_link href={~p"/cases"} current_path={@current_path}>Cases</.nav_link>
          </li>
          <li :if={Varsel.Accounts.can_list_users?(@current_user)} class="shrink-0">
            <.nav_link href={~p"/users"} current_path={@current_path}>Users</.nav_link>
          </li>
          <li
            :if={Ash.can?({Varsel.Predisclosure.PredisclosureList, :read}, @current_user)}
            class="shrink-0"
          >
            <.nav_link href={~p"/predisclosure-lists"} current_path={@current_path}>Lists</.nav_link>
          </li>
          <li
            :if={Ash.can?({Varsel.SystemMessages.SystemMessage, :list}, @current_user)}
            class="shrink-0"
          >
            <.nav_link href={~p"/system-messages"} current_path={@current_path}>Messages</.nav_link>
          </li>
        </ul>

        <div class="shrink-0 flex items-center gap-2">
          <%= if @socket && @current_user do %>
            {live_render(@socket, VarselWeb.NotificationBellLive,
              id: "notification-bell",
              sticky: false
            )}
          <% end %>
          <div class="hidden sm:block"><.theme_toggle /></div>
          <div :if={@current_user} class="dropdown dropdown-end">
            <div
              tabindex="0"
              role="button"
              aria-label="Account menu"
              class="btn btn-ghost btn-sm btn-circle text-white hover:bg-white/10"
            >
              <.avatar_disc user={@current_user} class="size-6" />
            </div>
            <ul
              tabindex="0"
              class="dropdown-content menu bg-base-100 text-base-content rounded-box shadow-lg border border-base-300 mt-2 w-56 p-2 z-50"
            >
              <li class="menu-title truncate">{@current_user.display_name}</li>
              <li><.link navigate={~p"/settings/account"}>Account</.link></li>
              <li><.link navigate={~p"/settings/notifications"}>Notification settings</.link></li>
              <li :if={Varsel.Accounts.can_list_api_keys?(@current_user)}>
                <.link navigate={~p"/settings/tokens"}>API Tokens</.link>
              </li>
              <li><.link href={~p"/sign-out"} method="delete">Sign out</.link></li>
            </ul>
          </div>
          <.link
            :if={is_nil(@current_user) and Varsel.Maintenance.mode() != :online}
            navigate={VarselWeb.SignInPath.for(@current_path)}
            rel="nofollow"
            aria-label="Sign in"
            data-tip="Sign in"
            class="btn btn-ghost btn-sm btn-circle text-white hover:bg-white/10 tooltip tooltip-bottom"
          >
            <.icon name="hero-arrow-right-end-on-rectangle" class="size-5" />
          </.link>

          <%!-- One entry per header item, in header order: app.css hides them by index. --%>
          <div class="dropdown dropdown-end priority-nav-more">
            <div
              tabindex="0"
              role="button"
              aria-label="More navigation"
              class="btn btn-ghost btn-sm text-white hover:bg-white/10"
            >
              <.icon name="hero-bars-3" class="size-5" />
            </div>
            <ul
              tabindex="0"
              class="priority-nav-more-menu dropdown-content menu bg-base-100 text-base-content rounded-box shadow-lg border border-base-300 mt-2 w-60 p-2 z-50"
            >
              <li><.more_link href={~p"/cves"} current_path={@current_path}>CVEs</.more_link></li>
              <li>
                <.more_link href={~p"/common-weaknesses"} current_path={@current_path}>
                  Weaknesses
                </.more_link>
              </li>
              <li>
                <h2 class="menu-title">Documentation</h2>
                <ul>
                  <li :for={{label, path} <- doc_links()}><.link href={path}>{label}</.link></li>
                </ul>
              </li>
              <li :if={Varsel.Cases.can_list_cases?(@current_user)}>
                <.more_link href={~p"/cases"} current_path={@current_path}>Cases</.more_link>
              </li>
              <li :if={Varsel.Accounts.can_list_users?(@current_user)}>
                <.more_link href={~p"/users"} current_path={@current_path}>Users</.more_link>
              </li>
              <li :if={Ash.can?({Varsel.Predisclosure.PredisclosureList, :read}, @current_user)}>
                <.more_link href={~p"/predisclosure-lists"} current_path={@current_path}>Lists</.more_link>
              </li>
              <li :if={Ash.can?({Varsel.SystemMessages.SystemMessage, :list}, @current_user)}>
                <.more_link href={~p"/system-messages"} current_path={@current_path}>Messages</.more_link>
              </li>
            </ul>
          </div>
        </div>
      </nav>
    </header>
    """
  end

  @doc """
  The floating dev-tools launcher (`VarselWeb.DevNav`), rendered only in
  dev/test builds where that module is compiled.
  """
  if Mix.env() in [:dev, :test] do
    def dev_nav(assigns) do
      ~H"""
      <VarselWeb.DevNav.dev_nav />
      """
    end
  else
    def dev_nav(assigns), do: ~H""
  end

  # The nav sections owning path prefixes; a link is active when it is the
  # most specific owner of the current path (so /settings/tokens lights up
  # "API Tokens").
  @nav_prefixes [
    "/cves",
    "/common-weaknesses",
    "/cases",
    "/users",
    "/predisclosure-lists",
    "/system-messages",
    "/settings/tokens",
    "/settings/notifications",
    "/notifications"
  ]

  attr :href, :string,
    required: true,
    doc: "a LiveView route — the nav navigates rather than reloads"

  attr :current_path, :string, default: nil
  slot :inner_block, required: true

  defp nav_link(assigns) do
    ~H"""
    <.link
      navigate={@href}
      class={[
        "eef-band-plain px-3 py-2 rounded hover:bg-white/10 transition-colors block",
        nav_active?(@current_path, @href) && "bg-white/10 font-semibold"
      ]}
    >
      {render_slot(@inner_block)}
    </.link>
    """
  end

  attr :href, :string, required: true
  attr :current_path, :string, default: nil
  slot :inner_block, required: true

  defp more_link(assigns) do
    ~H"""
    <.link navigate={@href} class={nav_active?(@current_path, @href) && "menu-active"}>
      {render_slot(@inner_block)}
    </.link>
    """
  end

  defp nav_active?(nil, _href), do: false

  defp nav_active?(current_path, href) do
    owner =
      @nav_prefixes
      |> Enum.filter(&(current_path == &1 or String.starts_with?(current_path, &1 <> "/")))
      |> Enum.max_by(&String.length/1, fn -> nil end)

    owner == href
  end

  @doc "Site footer with EEF navy band."
  def site_footer(assigns) do
    ~H"""
    <footer class="eef-band mt-16">
      <div class="container mx-auto px-4 sm:px-6 lg:px-8 max-w-6xl py-12 grid grid-cols-2 md:grid-cols-4 gap-8 text-sm">
        <div class="col-span-2 md:col-span-1">
          <div class="flex items-center gap-3 mb-3 text-white">
            <.eef_logo class="h-20" id="eef-logo-footer" type={:footer} />
            <span class="italic font-black text-white text-xl border-l border-white/20 pl-3">CNA</span>
          </div>
          <p class="text-white/60 leading-relaxed">
            The Erlang Ecosystem Foundation's CVE Numbering Authority for the BEAM ecosystem.
          </p>
        </div>

        <div>
          <p class="eef-eyebrow mb-3">Records</p>
          <ul class="space-y-2">
            <li><.link navigate={~p"/cves"}>All CVEs</.link></li>
            <li><.link navigate={~p"/common-weaknesses"}>Common Weaknesses</.link></li>
            <li><.link href={~p"/cves/index.json"}>CVE index (JSON)</.link></li>
            <li><.link href={~p"/osv/all.json"}>OSV feed (JSON)</.link></li>
            <li><.link href={~p"/data-sources"}>Data Sources</.link></li>
          </ul>
        </div>

        <div>
          <p class="eef-eyebrow mb-3">Process</p>
          <ul class="space-y-2">
            <li><.link href={~p"/scope"}>Scope</.link></li>
            <li><.link href={~p"/cve-criteria"}>CVE Criteria</.link></li>
            <li><.link href={~p"/maintainer-process"}>Maintainer Process</.link></li>
            <li><.link href={~p"/coordinator-process"}>Coordinator Process</.link></li>
            <li><.link href={~p"/guide"}>Varsel Guide</.link></li>
          </ul>
        </div>

        <div>
          <p class="eef-eyebrow mb-3">More</p>
          <ul class="space-y-2">
            <li><.link navigate={~p"/report"}>Report a Vulnerability</.link></li>
            <li><.link href={~p"/contact"}>Contact</.link></li>
            <li><.link href={~p"/security-policy"}>Security Policy</.link></li>
            <li><.link href={~p"/data-licensing"}>Data Licensing</.link></li>
            <li><.link href="https://erlef.org/" target="_blank" rel="noopener">erlef.org</.link></li>
          </ul>
        </div>
      </div>
      <div class="border-t border-white/10">
        <div class="container mx-auto px-4 sm:px-6 lg:px-8 max-w-6xl py-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-white/50">
          <span>
            © {Date.utc_today().year} Erlang Ecosystem Foundation. EEF CNA data licensed <.link href={
              ~p"/data-licensing"
            }>CC-BY 4.0</.link>.
          </span>
          <span class="flex items-center gap-x-4">
            <.link href={~p"/privacy-policy"}>Privacy Policy</.link>
            <.link href={~p"/terms-and-conditions"}>Terms &amp; Conditions</.link>
          </span>
        </div>
      </div>
    </footer>
    """
  end

  defp doc_links do
    [
      {"Scope", ~p"/scope"},
      {"CVE Criteria", ~p"/cve-criteria"},
      {"Security Policy", ~p"/security-policy"},
      {"Maintainer Process", ~p"/maintainer-process"},
      {"Coordinator Process", ~p"/coordinator-process"},
      {"Varsel Guide", ~p"/guide"},
      {"Data Licensing", ~p"/data-licensing"},
      {"Data Sources", ~p"/data-sources"},
      {"Contact", ~p"/contact"}
    ]
  end

  @doc """
  Provides dark vs light theme toggle based on themes defined in app.css.

  See <head> in root.html.heex which applies the theme before page load.
  """
  def theme_toggle(assigns) do
    ~H"""
    <%!-- Lives in the navy nav band in both themes, so it uses fixed white-on-navy
         colors rather than theme-relative base tokens. --%>
    <div class="relative flex flex-row items-center rounded-full border border-white/20 bg-white/10">
      <div class="absolute w-1/3 h-full rounded-full bg-white/25 left-0 [[data-theme=light]_&]:left-1/3 [[data-theme=dark]_&]:left-2/3 transition-[left]" />

      <button
        class="relative flex p-2 cursor-pointer w-1/3 text-white"
        phx-click={JS.dispatch("phx:set-theme")}
        data-phx-theme="system"
        aria-label="Use system theme"
      >
        <.icon name="hero-computer-desktop-micro" class="size-4 opacity-70 hover:opacity-100" />
      </button>

      <button
        class="relative flex p-2 cursor-pointer w-1/3 text-white"
        phx-click={JS.dispatch("phx:set-theme")}
        data-phx-theme="light"
        aria-label="Use light theme"
      >
        <.icon name="hero-sun-micro" class="size-4 opacity-70 hover:opacity-100" />
      </button>

      <button
        class="relative flex p-2 cursor-pointer w-1/3 text-white"
        phx-click={JS.dispatch("phx:set-theme")}
        data-phx-theme="dark"
        aria-label="Use dark theme"
      >
        <.icon name="hero-moon-micro" class="size-4 opacity-70 hover:opacity-100" />
      </button>
    </div>
    """
  end
end
