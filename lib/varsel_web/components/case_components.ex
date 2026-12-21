# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseComponents do
  @moduledoc """
  Components of the case pages: the header every tab shares, the lifecycle
  stepper, the section rail with readiness markers, the unified activity
  feed, and rendered case markdown.
  """

  use Phoenix.Component

  import Phoenix.HTML, only: [raw: 1]

  import VarselWeb.CoreComponents,
    only: [
      code_block: 1,
      copy_button: 1,
      icon: 1,
      mono_chip: 1,
      page_header: 1,
      cvss_breakdown: 1,
      cvss_changes: 1,
      scope_tab: 1,
      severity_chip: 1,
      state: 1,
      tlp_chip: 1
    ]

  import VarselWeb.UserComponents, only: [avatar_disc: 1, user_badge: 1, user_name: 1]

  alias Phoenix.LiveView.JS
  alias Varsel.Cases.Case.Tlp
  alias Varsel.Cases.Case.Tlp.Label
  alias Varsel.Cases.CaseMetric
  alias Varsel.Cases.CommentReaction.Emoji
  alias Varsel.Cases.Markdown
  alias Varsel.Cases.WordDiff

  @lifecycle [draft: "Draft", review: "Review", approved: "Approved", published: "Published"]

  @doc """
  Renders the band every case tab shares: the CVE ID, the TLP label, the
  title, the lifecycle stepper, the actions, and the tabs that lead to the
  other pages of the case.

  The tabs are a priority+ nav: `assets/js/priority_nav.js` measures them and
  moves whatever does not fit into the `…` menu, which lists every tab in the
  same order so the per-index rules in app.css hide the right ones.
  """
  attr :case_record, :map,
    required: true,
    doc: "needs `:cve_id`, `:title`, `:inserted_at`, `:state` and `:tlp`, and `:upstream_cve` for the upstream badge"

  attr :public_href, :string,
    default: nil,
    doc: "the public CVE page, once the record is published"

  attr :tabs, :list,
    required: true,
    doc: "maps of `:id`, `:label`, `:navigate` and an optional `:count` and `:unseen`, in display order"

  attr :active, :atom, required: true, doc: "the `:id` of the tab this page is"

  slot :actions, doc: "the lifecycle actions and anything else the tab offers"

  def case_header(assigns) do
    ~H"""
    <.page_header>
      <:eyebrow>
        Case
        <span :if={@case_record.cve_id} class="font-mono">
          ·
          <.link
            :if={@public_href}
            href={@public_href}
            title="View the published CVE page"
            class="link link-hover"
          >{@case_record.cve_id}</.link>
          <span :if={is_nil(@public_href)}>{@case_record.cve_id}</span>
        </span>
        <span
          :if={Map.get(@case_record, :upstream_cve) == true}
          class="badge badge-info badge-xs align-middle"
          title="Another CNA assigned this CVE. Publishing adds this CNA's enrichment as an ADP container."
        >
          upstream
        </span>
        <.copy_button
          :if={@case_record.cve_id}
          value={@case_record.cve_id}
          label={"Copy #{@case_record.cve_id}"}
          class="align-text-bottom"
        />
        <span :if={is_nil(@case_record.cve_id)} class="opacity-60">· no CVE ID assigned</span>
        <.tlp_chip
          id="case-tlp"
          label={@case_record.tlp.label}
          caveat={@case_record.tlp.caveat}
          class="align-middle"
        />
        <span class="text-base-content/50">
          · draft opened {Calendar.strftime(@case_record.inserted_at, "%b %-d, %Y")}
        </span>
      </:eyebrow>
      <:title>{@case_record.title || "Untitled case"}</:title>
      <:meta>
        <.lifecycle_stepper state={@case_record.state} />
        <%!-- Priority+: as many tabs as fit, the rest under "More". The gauge
              and the menu's order must match the list's, see priority_nav.js. --%>
        <div class="relative flex items-center gap-2 text-sm mt-3">
          <span id="case-tabs-gauge" class="priority-nav-gauge" phx-update="ignore"></span>
          <ul class="priority-nav flex min-w-0 flex-1 items-center gap-4">
            <li :for={tab <- @tabs} class="shrink-0">
              <.link navigate={tab.navigate}>
                <.scope_tab
                  active?={tab.id == @active}
                  label={tab.label}
                  count={tab[:count]}
                  unseen={tab[:unseen]}
                />
              </.link>
            </li>
          </ul>
          <div class="dropdown dropdown-end priority-nav-more shrink-0">
            <div
              tabindex="0"
              role="button"
              aria-label="More tabs"
              class="btn btn-ghost btn-xs -mt-1"
            >
              <.icon name="hero-ellipsis-horizontal-mini" class="size-5" />
            </div>
            <ul
              tabindex="0"
              class="priority-nav-more-menu dropdown-content menu bg-base-100 text-base-content rounded-box shadow-lg border border-base-300 mt-2 w-56 p-2 z-50"
            >
              <li :for={tab <- @tabs}>
                <.link navigate={tab.navigate} class={tab.id == @active && "menu-active"}>
                  {tab.label}
                  <span :if={tab[:count]} class="badge badge-sm badge-ghost">{tab[:count]}</span>
                  <span
                    :if={tab[:unseen]}
                    class="size-1.5 rounded-full bg-info"
                    title={tab[:unseen]}
                    aria-label={tab[:unseen]}
                    role="img"
                  ></span>
                </.link>
              </li>
            </ul>
          </div>
        </div>
      </:meta>
      <:actions :if={@actions != []}>{render_slot(@actions)}</:actions>
    </.page_header>
    """
  end

  @inline_actions ~w(accept triage withdraw assign_cve_id request_review request_changes approve publish reopen)a
  @menu_actions ~w(recheck_drift split merge reject close)a

  @doc """
  Renders the lifecycle actions offered on a case, in a fixed order.

  The actions that move the case along sit in the bar. The rest sit under
  the `⋯` menu. The caller decides which actions the actor may take.
  """
  attr :actions, :list,
    required: true,
    doc: "the actions to offer: any of #{inspect(@inline_actions ++ @menu_actions)}"

  attr :publish_href, :string, default: nil, doc: "where `:publish` leads"

  def case_actions(assigns) do
    assigns =
      assign(assigns,
        inline: Enum.filter(@inline_actions, &(&1 in assigns.actions)),
        menu: Enum.filter(@menu_actions, &(&1 in assigns.actions))
      )

    ~H"""
    <div class="flex flex-wrap items-center gap-2">
      <.case_action :for={action <- @inline} action={action} publish_href={@publish_href} />
      <div :if={@menu != []} class="dropdown dropdown-end">
        <div tabindex="0" role="button" aria-label="More case actions" class="btn btn-sm btn-ghost">
          <.icon name="hero-ellipsis-horizontal-mini" class="size-5" />
        </div>
        <ul
          tabindex="0"
          class="dropdown-content menu bg-base-100 text-base-content rounded-box shadow-lg border border-base-300 mt-2 w-56 p-2 z-50"
        >
          <li :for={action <- @menu}>
            <button
              :if={action == :recheck_drift}
              id="recheck-case-drift"
              type="button"
              phx-click="lifecycle"
              phx-value-action={action}
            >
              {menu_label(action)}
            </button>
            <button
              :if={action != :recheck_drift}
              type="button"
              phx-click="open_lifecycle_modal"
              phx-value-modal={action}
              class={action in [:reject, :close] && "text-error"}
            >
              {menu_label(action)}
            </button>
          </li>
        </ul>
      </div>
    </div>
    """
  end

  attr :action, :atom, required: true
  attr :publish_href, :string, default: nil

  defp case_action(%{action: :publish} = assigns) do
    ~H"""
    <.link navigate={@publish_href} class="btn btn-sm btn-eef">Publish</.link>
    """
  end

  defp case_action(%{action: :assign_cve_id} = assigns) do
    ~H"""
    <button
      type="button"
      class="btn btn-sm btn-eef-quiet"
      phx-click="open_lifecycle_modal"
      phx-value-modal="cve"
    >
      Assign CVE ID
    </button>
    """
  end

  defp case_action(assigns) do
    ~H"""
    <button
      type="button"
      class={["btn btn-sm", action_class(@action)]}
      phx-click="lifecycle"
      phx-value-action={@action}
    >
      {action_label(@action)}
    </button>
    """
  end

  defp action_class(action) when action in [:accept, :request_review, :approve], do: "btn-eef"
  defp action_class(:withdraw), do: "btn-error"
  defp action_class(:reopen), do: "btn-ghost"
  defp action_class(_action), do: "btn-eef-quiet"

  defp action_label(:accept), do: "Accept case"
  defp action_label(:triage), do: "Under triage"
  defp action_label(:withdraw), do: "Withdraw report"
  defp action_label(:request_review), do: "Request review"
  defp action_label(:request_changes), do: "Request changes"
  defp action_label(:approve), do: "Approve"
  defp action_label(:reopen), do: "Reopen"

  defp menu_label(:recheck_drift), do: "Recheck drift"
  defp menu_label(:split), do: "Split off a finding…"
  defp menu_label(:merge), do: "Merge into another case…"
  defp menu_label(:reject), do: "Reject case…"
  defp menu_label(:close), do: "Close case…"

  @doc """
  Renders a search box over the cases it matched, one radio per case, for a
  form that acts on the chosen one.

  The caller owns the search: the box is named `query`, so the form's
  `phx-change` receives each keystroke, and `cases` is what the caller found
  for it. Callers must load `:cve_id`.
  """
  attr :id, :string, required: true
  attr :name, :string, default: "case_id", doc: "the param the chosen id is submitted under"
  attr :query, :string, required: true
  attr :cases, :list, required: true, doc: "the cases the query matched"
  attr :selected, :string, default: nil, doc: "the id of the chosen case, if any"
  attr :more?, :boolean, default: false, doc: "whether more cases matched than are listed"
  attr :placeholder, :string, default: "Search by title, CVE ID or package…"

  def case_picker(assigns) do
    ~H"""
    <div id={@id} class="w-full space-y-2">
      <label class="input input-sm input-bordered flex w-full items-center gap-2">
        <.icon name="hero-magnifying-glass-mini" class="size-4 shrink-0 text-base-content/40" />
        <input
          type="search"
          name="query"
          value={@query}
          placeholder={@placeholder}
          autocomplete="off"
          phx-debounce="200"
          phx-mounted={JS.focus()}
          class="min-w-0 grow bg-transparent focus:outline-none"
        />
      </label>
      <p :if={@cases == []} class="px-1 text-xs text-base-content/60">No case matches.</p>
      <ul
        :if={@cases != []}
        class="lane-card max-h-56 divide-y divide-base-300 overflow-y-auto rounded-md border border-base-300"
      >
        <li :for={case_record <- @cases}>
          <label class="flex cursor-pointer items-center gap-2 px-2 py-1.5 text-sm hover:bg-base-300/40 has-[:checked]:bg-base-300/60">
            <input
              type="radio"
              name={@name}
              value={case_record.id}
              checked={case_record.id == @selected}
              required
              class="radio radio-xs"
            />
            <span class="min-w-0 flex-1 truncate">{case_record.title || "Untitled case"}</span>
            <span class="badge badge-outline badge-xs shrink-0">
              {Phoenix.Naming.humanize(case_record.state)}
            </span>
            <span :if={case_record.cve_id} class="shrink-0 font-mono text-xs text-base-content/60">
              {case_record.cve_id}
            </span>
          </label>
        </li>
      </ul>
      <p :if={@more?} class="px-1 text-xs text-base-content/60">
        More cases match. Keep typing to narrow the list.
      </p>
    </div>
    """
  end

  @doc """
  Renders the case lifecycle as a stepper: done steps ✓, the current step
  filled, upcoming steps hollow. `:publishing` renders as the Published step
  in progress; a closed case shows a terminal pill instead of a pipeline.
  """
  attr :state, :atom, required: true

  def lifecycle_stepper(%{state: :closed} = assigns) do
    ~H"""
    <div class="flex items-center gap-2 mt-2 text-sm text-base-content/60">
      <span class="badge badge-neutral badge-sm">Closed</span> terminal — reopen to continue
    </div>
    """
  end

  def lifecycle_stepper(%{state: :merged} = assigns) do
    ~H"""
    <div class="flex items-center gap-2 mt-2 text-sm text-base-content/60">
      <span class="badge badge-neutral badge-sm">Merged</span> another case took over its reports
    </div>
    """
  end

  def lifecycle_stepper(%{state: state} = assigns) when state in [:submitted, :triage] do
    ~H"""
    <div class="flex items-center gap-2 mt-2 text-sm text-base-content/60">
      <span class={["badge badge-sm", if(@state == :triage, do: "badge-info", else: "badge-warning")]}>
        {if @state == :triage, do: "Under triage", else: "Submitted"}
      </span>
      the CNA decides whether to accept this case
    </div>
    """
  end

  def lifecycle_stepper(assigns) do
    assigns = assign(assigns, :steps, lifecycle_steps(assigns.state))

    ~H"""
    <div class="flex flex-wrap items-center gap-y-1 mt-2.5">
      <%= for {{label, status}, index} <- Enum.with_index(@steps) do %>
        <div :if={index > 0} class={["w-4 sm:w-8 h-0.5 mx-1.5 sm:mx-2", stepper_line_class(status)]}>
        </div>
        <span class={[
          "flex items-center gap-1.5 text-xs font-semibold whitespace-nowrap",
          stepper_text_class(status)
        ]}>
          <span class={[
            "size-[18px] rounded-full border-2 inline-flex items-center justify-center text-[0.6rem]",
            stepper_dot_class(status)
          ]}>
            {if status == :done, do: "✓", else: index + 1}
          </span>
          {label}
        </span>
      <% end %>
    </div>
    """
  end

  defp lifecycle_steps(state) do
    current = lifecycle_index(state)

    @lifecycle
    |> Enum.with_index(1)
    |> Enum.map(fn {{step, label}, index} ->
      label = if step == :published and state == :publishing, do: "Publishing…", else: label

      cond do
        state == :published -> {label, :done}
        index < current -> {label, :done}
        index == current -> {label, :current}
        true -> {label, :todo}
      end
    end)
  end

  defp lifecycle_index(:draft), do: 1
  defp lifecycle_index(:review), do: 2
  defp lifecycle_index(:approved), do: 3
  defp lifecycle_index(:publishing), do: 4
  defp lifecycle_index(_published_or_other), do: 4

  defp stepper_line_class(:todo), do: "bg-base-300"
  defp stepper_line_class(_done_or_current), do: "bg-success/50"

  defp stepper_text_class(:done), do: "text-base-content/60"
  defp stepper_text_class(:current), do: "text-base-content"
  defp stepper_text_class(:todo), do: "text-base-content/40"

  defp stepper_dot_class(:done), do: "border-success text-success"
  defp stepper_dot_class(:current), do: "border-primary bg-primary text-primary-content"
  defp stepper_dot_class(:todo), do: "border-base-300 text-base-content/40"

  @doc """
  The workspace's section rail: anchor links with a readiness marker
  (✓ ready, ● needs work) or an open-suggestion count (◆ n) on the right.
  Sections are maps with `:id`, `:label`, `:status` and optional
  `:suggestions`.

  The SectionRail hook owns the interaction: it scrolls anchor clicks
  (LiveView's history bookkeeping breaks native smooth fragment scrolling)
  and marks the entry nearest the viewport top with `.is-active`.
  """
  attr :sections, :list, required: true
  attr :id, :string, default: "section-rail"
  attr :class, :any, default: nil

  def section_nav(assigns) do
    ~H"""
    <nav id={@id} phx-hook="SectionRail" class={["text-sm", @class]}>
      <.link
        :for={section <- @sections}
        href={"##{section.id}"}
        class={[
          "rail-link flex items-center gap-2 rounded-[var(--radius-field)] px-2.5 py-1.5 text-base-content/70 hover:bg-base-200 hover:text-base-content",
          section.id == "suggestions" && "mt-2 border-t border-base-300 pt-2.5"
        ]}
      >
        <span class="truncate">{section.label}</span>
        <span
          :if={Map.get(section, :suggestions, 0) > 0}
          class="ml-auto text-info text-xs font-bold tabular-nums"
          title="Open suggestions"
        >
          ◆ {section.suggestions}
        </span>
        <span
          :if={Map.get(section, :suggestions, 0) == 0 and section.status == :ok}
          class="ml-auto text-success text-xs"
          title="Ready"
        >
          ✓
        </span>
        <span
          :if={Map.get(section, :suggestions, 0) == 0 and section.status == :attention}
          class="ml-auto text-warning text-xs"
          title="Needs work"
        >
          ●
        </span>
      </.link>
    </nav>
    """
  end

  @doc """
  The unified activity feed: comments, suggestions and other case events
  interleaved, newest first. Entries are maps with `:kind`
  (:comment | :proposal | :event), `:who`, `:at`, `:body` and `:markdown?`.

  An entry with `:navigate` renders its body as a link to where the thing
  itself is read, for a feed that summarizes rather than reproduces it.

  An entry with `:who_label` names its author with that text, for an author
  who holds no account here: a GitHub login on a comment read from an
  advisory. An entry with `:who_suffix` keeps its author's name and adds that
  text after it, for an account that wrote somewhere else.
  """
  attr :entries, :list, required: true

  def activity_feed(assigns) do
    ~H"""
    <ol class="text-sm">
      <li
        :for={entry <- @entries}
        class="relative border-l-2 border-base-300 ml-1 pl-4 pb-4 last:pb-0"
      >
        <span class={[
          "absolute -left-[5px] top-1.5 size-2 rounded-full",
          feed_dot_class(entry.kind)
        ]}></span>
        <p class="text-xs text-base-content/60">
          <span :if={entry[:who_label]} class="font-semibold text-base-content/90">
            {entry[:who_label]}
          </span>
          <.user_name
            :if={!entry[:who_label]}
            user={entry.who}
            class="font-semibold text-base-content/90"
          />
          <span :if={entry[:who_suffix]} class="text-base-content/50">{entry[:who_suffix]}</span>
          <span class="text-base-content/50">· {relative_time(entry.at)}</span>
        </p>
        <.markdown :if={entry[:markdown?]} content={entry.body} class="prose-xs" />
        <p :if={!entry[:markdown?]} class="text-base-content/70">
          <.link :if={entry[:navigate]} navigate={entry[:navigate]} class="link link-hover">
            {entry.body}
          </.link>
          <span :if={!entry[:navigate]}>{entry.body}</span><span
            :if={entry[:chip]}
            class="font-mono text-[11px] bg-base-300 rounded px-1 py-px mx-1"
          >{entry.chip}</span>{entry[:suffix]}
        </p>
      </li>
    </ol>
    <p :if={@entries == []} class="text-sm text-base-content/60">Nothing yet.</p>
    """
  end

  @doc """
  Renders one comment as its own card: a header strip naming the author and
  when they wrote, and the body below it.

  A comment read from the case's linked GitHub advisory names its GitHub
  author by login and links to itself on GitHub, so a reader can tell the
  two streams apart and follow one back to where it was written.

  Mentions render as chips, and a mention of `viewer_id` stands out as the
  viewer's own. Reactions sit under the body; with `can_react` a click on one
  pushes `toggle_reaction` with the comment's `comment_id` and the emoji as
  `reaction`. A `collapsible` card folds a long body behind a toggle.

  Callers must load the author's `:avatar_url` and `:display_name`, and the
  comment's `reactions` with each one's user `:display_name`. The comment's
  files render under the body when its `attachments` are loaded, as
  `attachment_list/1` needs them. With `attachments_href` the card links to
  them there instead.
  """
  attr :comment, :any, required: true
  attr :row_id, :string, default: nil, doc: "the card's DOM id, for an anchor"
  attr :viewer_id, :string, default: nil, doc: "the signed-in user's id"
  attr :can_react, :boolean, default: false
  attr :collapsible, :boolean, default: false

  attr :attachments_href, :string,
    default: nil,
    doc: "where the comment's files are listed, for a card that links to them instead of listing them"

  def comment_card(assigns) do
    ~H"""
    <article
      id={@row_id}
      class="lane-card rounded-lg border border-base-300 text-sm scroll-mt-4 overflow-hidden"
    >
      <div class="flex items-center gap-2 border-b border-base-300 bg-base-200/60 px-3 py-2">
        <%= cond do %>
          <% @comment.source == :github && @comment.author -> %>
            <.avatar_disc user={@comment.author} variant={:a} />
            <.user_name user={@comment.author} class="font-bold" />
            <span class="text-xs text-base-content/50">{github_author(@comment)}</span>
          <% @comment.source == :github -> %>
            <.icon
              name="hero-chat-bubble-left-ellipsis-micro"
              class="size-4 shrink-0 text-base-content/50"
            />
            <span class="font-bold">{github_author(@comment)}</span>
          <% true -> %>
            <.avatar_disc user={@comment.author} variant={:a} />
            <.user_name user={@comment.author} class="font-bold" />
        <% end %>
        <span class="text-base-content/60">commented</span>
        <.link
          :if={@comment.source == :github && @comment.github_html_url}
          href={@comment.github_html_url}
          target="_blank"
          rel="noopener"
          class="badge badge-ghost badge-sm gap-1 hover:underline"
        >
          on GitHub
        </.link>
        <span
          :if={@comment.source == :github && !@comment.github_html_url}
          class="badge badge-ghost badge-sm"
        >
          on GitHub
        </span>
        <.relative_timestamp
          at={@comment.inserted_at}
          class="ml-auto shrink-0 text-xs text-base-content/50"
        />
      </div>
      <div class="px-3 py-2.5">
        <div
          id={@row_id && "#{@row_id}-body"}
          class={[
            "relative",
            @collapsible && long_comment?(@comment.body) && "max-h-27 overflow-hidden"
          ]}
        >
          <.comment_markdown content={@comment.body} viewer_id={@viewer_id} />
          <div
            :if={@collapsible && long_comment?(@comment.body)}
            id={@row_id && "#{@row_id}-fade"}
            class="pointer-events-none absolute inset-x-0 bottom-0 h-12 bg-linear-to-t from-(--lane-card-bg)"
          />
        </div>
        <button
          :if={@collapsible && long_comment?(@comment.body)}
          type="button"
          id={@row_id && "#{@row_id}-toggle"}
          class="link link-hover text-xs text-primary mt-1"
          aria-expanded="false"
          phx-click={
            JS.toggle_class("max-h-27 overflow-hidden", to: "##{@row_id}-body")
            |> JS.toggle(to: "##{@row_id}-fade")
            |> JS.toggle(to: "##{@row_id}-toggle [data-more]")
            |> JS.toggle(to: "##{@row_id}-toggle [data-less]")
            |> JS.toggle_attribute({"aria-expanded", "true", "false"})
          }
        >
          <span data-more>Show more</span>
          <span data-less class="hidden">Show less</span>
        </button>
        <.link
          :if={@attachments_href && loaded(@comment, :attachments) != []}
          id={@row_id && "#{@row_id}-attachments-link"}
          navigate={@attachments_href}
          class="link link-hover text-xs text-primary mt-2 inline-flex items-center gap-1"
        >
          <.icon name="hero-paper-clip-micro" class="size-4" />
          {attachment_count(loaded(@comment, :attachments))}
        </.link>
        <.attachment_list
          :if={!@attachments_href}
          attachments={loaded(@comment, :attachments)}
          list_id={"#{@row_id || "comment-#{@comment.id}"}-attachments"}
          subject={{:comment, @comment.id}}
          class="mt-2"
        />
        <.comment_reactions
          comment={@comment}
          row_id={@row_id}
          viewer_id={@viewer_id}
          can_react={@can_react}
        />
      </div>
    </article>
    """
  end

  # A body past this folds in a collapsible card: a short paragraph or two
  # stays whole.
  defp long_comment?(body), do: String.length(body) > 600 or length(String.split(body, "\n")) > 8

  @doc """
  Renders a comment body: case markdown with emoji shortcodes and mention
  chips. A mention of `viewer_id` is marked as the viewer's own.
  """
  attr :content, :string, required: true
  attr :viewer_id, :string, default: nil
  attr :class, :any, default: "prose-sm"

  # `to_comment_html/2` sanitizes its output.
  # sobelow_skip ["XSS.Raw"]
  def comment_markdown(assigns) do
    ~H"""
    <div class={["prose prose-sm max-w-none", @class]}>
      {raw(Markdown.to_comment_html(@content, viewer_id: @viewer_id))}
    </div>
    """
  end

  @doc """
  Renders the files attached to a comment or a report, with a warning that a
  downloaded file may be harmful.

  A click asks the reader to confirm, then pushes `download_attachment` with
  the file's `attachment_id` and this list's `target`. The answer,
  `attachment_download`, carries a short-lived link that the list's hook
  follows (see `VarselWeb.AttachmentDownload`). With more than one file, a
  "Download all" button pushes `download_attachments` for `subject`, which
  downloads them as one ZIP archive. Nothing renders for an empty list.

  Callers must load each attachment's `:filename`, `:content_type` and
  `:byte_size`.
  """
  attr :attachments, :list, required: true
  attr :list_id, :string, required: true, doc: "the list's DOM id, which its hook answers to"

  attr :subject, :any,
    default: nil,
    doc: "`{:comment, id}` or `{:report, id}`, the files' owner, for the download of all of them"

  attr :class, :any, default: nil

  def attachment_list(assigns) do
    ~H"""
    <div
      :if={@attachments != []}
      id={@list_id}
      phx-hook=".AttachmentDownload"
      class={["rounded-box border border-base-300 bg-base-200/40 px-3 py-2", @class]}
    >
      <div class="flex items-start gap-2">
        <p class="flex items-start gap-1.5 text-xs text-[var(--warning-ink)]">
          <.icon name="hero-exclamation-triangle-micro" class="size-4 shrink-0" />
          <span>
            Attached files come from the people on the case and are not checked.
            Downloading and opening them may be dangerous.
          </span>
        </p>
        <button
          :if={@subject && length(@attachments) > 1}
          type="button"
          id={"#{@list_id}-download-all"}
          class="btn btn-xs btn-ghost ml-auto shrink-0"
          phx-click="download_attachments"
          phx-value-subject={elem(@subject, 0)}
          phx-value-subject_id={elem(@subject, 1)}
          phx-value-target={@list_id}
          data-confirm={"Download all #{length(@attachments)} files as one ZIP archive? Files from others may be harmful. Open them only if you trust them."}
        >
          <.icon name="hero-archive-box-arrow-down-micro" class="size-4" /> Download all
        </button>
      </div>
      <ul class="mt-1.5 space-y-1">
        <li
          :for={attachment <- @attachments}
          id={"#{@list_id}-#{attachment.id}"}
          class="flex items-center gap-2 text-sm"
        >
          <.icon name="hero-paper-clip-micro" class="size-4 shrink-0 text-base-content/50" />
          <span class="min-w-0 truncate font-medium" title={attachment.filename}>
            {attachment.filename}
          </span>
          <span class="shrink-0 text-xs text-base-content/50">
            {format_size(attachment.byte_size)} · {attachment.content_type}
          </span>
          <button
            type="button"
            id={"#{@list_id}-#{attachment.id}-download"}
            class="btn btn-xs btn-ghost ml-auto shrink-0"
            phx-click="download_attachment"
            phx-value-attachment_id={attachment.id}
            phx-value-target={@list_id}
            data-confirm={"Download #{attachment.filename}? Files from others may be harmful. Open it only if you trust it."}
          >
            <.icon name="hero-arrow-down-tray-micro" class="size-4" /> Download
          </button>
        </li>
      </ul>
    </div>
    <script :type={Phoenix.LiveView.ColocatedHook} name=".AttachmentDownload">
      export default {
        mounted() {
          this.handleEvent("attachment_download", ({target, url}) => {
            if (target !== this.el.id) return
            const link = document.createElement("a")
            link.href = url
            link.download = ""
            link.rel = "noopener"
            document.body.appendChild(link)
            link.click()
            link.remove()
          })
        }
      }
    </script>
    """
  end

  @doc """
  Renders the people on a case: who is assigned, in which case role, and who
  is invited and has not signed in yet.

  Each row says what the viewer may do with it. A row the viewer may change
  shows its role as a select that pushes `set_assignment_role` with
  `row_id` and `role`. Removing pushes `unassign_user` or `withdraw_invite`
  with the row's `id`.
  """
  attr :people, :list,
    required: true,
    doc:
      "`%{row_id, user, role, can_set_role?, can_remove?}`, and optionally the avatar `variant` and the `global_role` (`:poc` or `:supporter`) for a viewer who may see it. The user needs `:avatar_url` and `:display_name`"

  attr :invites, :list,
    default: [],
    doc:
      "`%{row_id, strategy, username, role, email_status, email, can_withdraw?}`, `email` nil unless the viewer may see it"

  def people_list(assigns) do
    ~H"""
    <ul id="case-people" class="-mx-1 divide-y divide-base-300/60 text-sm">
      <li
        :for={person <- @people}
        id={"person-#{person.row_id}"}
        class="flex items-center gap-2.5 px-1 py-2"
      >
        <.avatar_disc user={person.user} variant={Map.get(person, :variant, :a)} class="size-7!" />
        <div class="min-w-0 flex-1">
          <span class="flex min-w-0 items-center gap-1.5">
            <.user_name user={person.user} class="truncate font-medium leading-tight" />
            <span
              :if={Map.get(person, :global_role)}
              id={"person-global-role-#{person.row_id}"}
              class="badge badge-outline badge-xs shrink-0"
            >
              {Varsel.Accounts.User.Role.label(person.global_role)}
            </span>
          </span>
          <.role_picker
            :if={person.can_set_role?}
            row_id={person.row_id}
            role={person.role}
            label={"Case role of #{person.user && person.user.display_name}"}
          />
          <span
            :if={!person.can_set_role?}
            id={"assignment-role-#{person.row_id}"}
            class="text-xs text-base-content/60"
          >
            {Varsel.Cases.CaseRole.label(person.role)}
          </span>
        </div>
        <button
          :if={person.can_remove?}
          type="button"
          class="btn btn-ghost btn-xs btn-square text-base-content/50 hover:text-error"
          phx-click="unassign_user"
          phx-value-id={person.row_id}
          data-confirm="Revoke this user's access to the case?"
          title="Remove from the case"
          aria-label={"Remove #{person.user && person.user.display_name} from the case"}
        >
          <.icon name="hero-x-mark-micro" class="size-4" />
        </button>
      </li>
      <li
        :for={invite <- @invites}
        id={"invite-#{invite.row_id}"}
        class="flex items-center gap-2.5 px-1 py-2"
      >
        <span
          class="inline-flex size-7 shrink-0 items-center justify-center rounded-full border-[1.5px] border-dashed border-base-content/30 text-base-content/40"
          title="Invited"
        >
          <.icon name="hero-envelope-micro" class="size-3.5" />
        </span>
        <div class="min-w-0 flex-1">
          <span class="block truncate font-mono text-xs leading-tight">
            {invite.strategy}/{invite.username}
          </span>
          <span class="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 text-xs text-base-content/60">
            <span id={"invite-role-#{invite.row_id}"}>{Varsel.Cases.CaseRole.label(invite.role)}</span>
            <span>·</span>
            <span>invited</span>
            <span class={["badge badge-xs", invite_status_class(invite.email_status)]}>
              {Varsel.Cases.CaseInvite.EmailStatus.label(invite.email_status)}
            </span>
            <span :if={invite.email} class="truncate">{invite.email}</span>
          </span>
        </div>
        <button
          :if={invite.can_withdraw?}
          type="button"
          class="btn btn-ghost btn-xs btn-square text-base-content/50 hover:text-error"
          phx-click="withdraw_invite"
          phx-value-id={invite.row_id}
          title="Withdraw the invite"
          aria-label={"Withdraw the invite of #{invite.strategy}/#{invite.username}"}
        >
          <.icon name="hero-x-mark-micro" class="size-4" />
        </button>
      </li>
    </ul>
    <p :if={@people == [] and @invites == []} class="text-sm text-base-content/60">
      No one assigned yet.
    </p>
    """
  end

  attr :row_id, :string, required: true
  attr :role, :atom, required: true
  attr :label, :string, required: true

  defp role_picker(assigns) do
    ~H"""
    <form id={"assignment-role-form-#{@row_id}"} phx-change="set_assignment_role" class="leading-none">
      <input type="hidden" name="row_id" value={@row_id} />
      <select
        name="role"
        aria-label={@label}
        class="select select-ghost select-xs h-5 min-h-0 -ml-2 w-32 px-2 pr-7 text-xs font-normal text-base-content/60"
      >
        <option :for={role <- Varsel.Cases.CaseRole.values()} value={role} selected={role == @role}>
          {Varsel.Cases.CaseRole.label(role)}
        </option>
      </select>
    </form>
    """
  end

  defp invite_status_class(:sent), do: "badge-success badge-outline"
  defp invite_status_class(:pending), do: "badge-info badge-outline"
  defp invite_status_class(:duplicate), do: "badge-ghost"
  defp invite_status_class(:skipped), do: "badge-warning badge-outline"
  defp invite_status_class(:erased), do: "badge-ghost"

  @doc """
  The options of a case role select, each saying what the role is for.
  """
  @spec case_role_options() :: [{String.t(), String.t()}]
  def case_role_options do
    [
      {"Observer: a reporter, or anyone the case keeps informed", "observer"},
      {"Maintainer of an affected package", "maintainer"},
      {"Coordinator for the CNA", "coordinator"}
    ]
  end

  @doc """
  Renders the file picker of a form that takes attachments, for the
  LiveView upload `upload`, with each picked file and its errors.
  """
  attr :upload, :any, required: true, doc: "the `Phoenix.LiveView.UploadConfig` from `@uploads`"
  attr :errors, :list, default: [], doc: "the form's errors on its `attachments` argument"

  attr :cancel, :string,
    default: "cancel_attachment",
    doc: "the event a remove click pushes, with `ref`"

  def attachment_input(assigns) do
    ~H"""
    <fieldset class="fieldset mb-2">
      <label class="label" for={@upload.ref}>Attachments</label>
      <.live_file_input upload={@upload} class="file-input file-input-sm w-full" />
      <p class="text-xs text-base-content/60">
        Up to {@upload.max_entries} files, each at most {format_size(@upload.max_file_size)},
        together at most {format_size(Varsel.Cases.Attachment.max_total_size())}.
      </p>
      <ul :if={@upload.entries != []} class="mt-1 space-y-1">
        <li
          :for={entry <- @upload.entries}
          id={"#{@upload.ref}-entry-#{entry.ref}"}
          class="flex items-center gap-2 text-sm"
        >
          <.icon name="hero-paper-clip-micro" class="size-4 shrink-0 text-base-content/50" />
          <span class="min-w-0 truncate">{entry.client_name}</span>
          <span class="shrink-0 text-xs text-base-content/50">{format_size(entry.client_size)}</span>
          <span
            :for={error <- upload_errors(@upload, entry)}
            class="text-xs text-[var(--error-ink)]"
          >
            {upload_error_message(error)}
          </span>
          <button
            type="button"
            class="btn btn-xs btn-ghost ml-auto"
            phx-click={@cancel}
            phx-value-ref={entry.ref}
            aria-label={"Remove #{entry.client_name}"}
          >
            <.icon name="hero-x-mark-micro" class="size-4" />
          </button>
        </li>
      </ul>
      <p :for={error <- upload_errors(@upload)} class="text-xs text-[var(--error-ink)]">
        {upload_error_message(error)}
      </p>
      <p :for={message <- @errors} class="text-xs text-[var(--error-ink)]">{message}</p>
    </fieldset>
    """
  end

  defp upload_error_message(:too_large), do: "This file is too large."
  defp upload_error_message(:too_many_files), do: "Too many files."
  defp upload_error_message(:not_accepted), do: "This file type is not accepted."
  defp upload_error_message(_error), do: "This file could not be uploaded."

  defp attachment_count([_one]), do: "1 attachment"
  defp attachment_count(attachments), do: "#{length(attachments)} attachments"

  defp loaded(record, key) do
    case Map.get(record, key) do
      list when is_list(list) -> list
      _not_loaded -> []
    end
  end

  defp format_size(bytes) when bytes < 1024, do: "#{bytes} B"
  defp format_size(bytes) when bytes < 1_048_576, do: "#{Float.round(bytes / 1024, 1)} KiB"
  defp format_size(bytes), do: "#{Float.round(bytes / 1_048_576, 1)} MiB"

  attr :comment, :any, required: true
  attr :row_id, :string, default: nil
  attr :viewer_id, :string, default: nil
  attr :can_react, :boolean, default: false

  defp comment_reactions(assigns) do
    assigns = assign(assigns, :groups, reaction_groups(assigns.comment, assigns.viewer_id))

    ~H"""
    <div
      :if={@groups != [] or @can_react}
      id={@row_id && "#{@row_id}-reactions"}
      class="mt-2 flex flex-wrap items-center gap-1"
    >
      <button
        :for={group <- @groups}
        type="button"
        class={[
          "btn btn-xs rounded-full gap-1 px-2 font-normal",
          if(group.mine?, do: "btn-soft btn-info border-info/40", else: "btn-ghost border-base-300")
        ]}
        title={group.title}
        aria-label={group.title}
        aria-pressed={to_string(group.mine?)}
        disabled={!@can_react}
        phx-click="toggle_reaction"
        phx-value-comment_id={@comment.id}
        phx-value-reaction={group.emoji}
        data-reaction={group.emoji}
      >
        <span>{Emoji.label(group.emoji)}</span>
        <span class="tabular-nums">{group.count}</span>
      </button>
      <div :if={@can_react} class="dropdown dropdown-top">
        <div
          tabindex="0"
          role="button"
          class="btn btn-ghost btn-xs btn-circle text-base-content/50"
          aria-label="Add a reaction"
          title="Add a reaction"
        >
          <.icon name="hero-face-smile-micro" class="size-4" />
        </div>
        <div
          tabindex="-1"
          class="dropdown-content z-10 mb-1 flex gap-0.5 rounded-box border border-base-300 bg-base-100 p-1 shadow"
        >
          <button
            :for={emoji <- Emoji.values()}
            type="button"
            class="btn btn-ghost btn-sm btn-square text-base"
            title={Emoji.description(emoji)}
            aria-label={Emoji.description(emoji)}
            phx-click="toggle_reaction"
            phx-value-comment_id={@comment.id}
            phx-value-reaction={emoji}
          >
            {Emoji.label(emoji)}
          </button>
        </div>
      </div>
    </div>
    """
  end

  # One chip per emoji given, in the picker's order.
  defp reaction_groups(comment, viewer_id) do
    by_emoji =
      case Map.get(comment, :reactions) do
        reactions when is_list(reactions) -> Enum.group_by(reactions, & &1.emoji)
        _not_loaded -> %{}
      end

    for emoji <- Emoji.values(), reactions = Map.get(by_emoji, emoji), reactions != nil do
      %{
        emoji: emoji,
        count: length(reactions),
        mine?: viewer_id != nil and Enum.any?(reactions, &(&1.user_id == viewer_id)),
        title: reaction_title(reactions, emoji)
      }
    end
  end

  defp reaction_title(reactions, emoji) do
    names = Enum.map_join(reactions, ", ", &reactor_name/1)
    "#{names} reacted with #{Emoji.description(emoji)}"
  end

  defp reactor_name(%{user: %{display_name: name}}) when is_binary(name), do: name
  defp reactor_name(_reaction), do: "Someone"

  defp github_author(%{github_author_login: login}) when is_binary(login), do: "@" <> login
  defp github_author(_comment), do: "Unknown GitHub user"

  # Comments are the warm hue; the palette's only non-status warm is amber.
  defp feed_dot_class(:comment), do: "bg-warning"
  defp feed_dot_class(:proposal), do: "bg-info"
  defp feed_dot_class(:state), do: "bg-success"
  defp feed_dot_class(_system_or_other), do: "bg-base-content/30"

  @doc """
  Renders a relative timestamp ("just now" / "5m ago" / "2h ago" / "3d ago"),
  falling back to an absolute date past 7 days; the full datetime always sits
  in the `title` attribute.
  """
  attr :at, :any, required: true
  attr :class, :any, default: nil

  def relative_timestamp(assigns) do
    ~H"""
    <span class={@class} title={Calendar.strftime(@at, "%Y-%m-%d %H:%M UTC")}>
      {relative_time(@at)}
    </span>
    """
  end

  @doc "The text used by `relative_timestamp/1`; exposed for inline composition."
  @spec relative_time(DateTime.t()) :: String.t()
  def relative_time(%DateTime{} = at) do
    seconds = DateTime.diff(DateTime.utc_now(), at, :second)

    cond do
      seconds < 60 -> "just now"
      seconds < 3600 -> "#{div(seconds, 60)}m ago"
      seconds < 86_400 -> "#{div(seconds, 3600)}h ago"
      seconds < 7 * 86_400 -> "#{div(seconds, 86_400)}d ago"
      true -> Calendar.strftime(at, "%b %-d, %Y")
    end
  end

  @doc """
  Renders a suggestion's change as an old → new diff over the raw field
  value (never markdown-rendered — what's being accepted is the raw
  text). When both sides are plain strings similar enough to merge
  (`Varsel.Cases.WordDiff`), renders one neutral body with removed words
  struck red and added words green, folding runs of untouched paragraphs
  behind a client-side toggle. Otherwise falls back to the stacked
  old-then-new blocks (pure additions/removals, dissimilar rewrites, and
  non-prose values all take this path). Either side may be absent (pure
  additions/removals always stack). Stacked slash-delimited single tokens
  (CVSS vectors) additionally emphasize their changed `/`-segments inside
  the rows (`WordDiff.stacked_highlight/2`). Two CVSS vectors also list the
  base metrics they change, in words (`cvss_changes/1`).
  """
  attr :old, :string, default: nil
  attr :new, :string, default: nil

  def suggestion_diff(assigns) do
    result = word_diff_result(assigns.old, assigns.new)

    highlight =
      if result == :stacked,
        do: WordDiff.stacked_highlight(assigns.old, assigns.new),
        else: :plain

    assigns = assign(assigns, result: result, highlight: highlight)

    ~H"""
    <div class="rounded-md border border-base-300 overflow-hidden text-sm">
      <.merged_diff_body :if={match?({:merged, _paragraphs}, @result)} paragraphs={elem(@result, 1)} />
      <%!-- phx-no-format: pre-wrap would render the formatter's indentation --%>
      <%= if @result == :stacked do %>
        <div
          :if={@old not in [nil, ""]}
          class="px-2.5 py-1 bg-error/10 text-error/80 line-through decoration-error/40 whitespace-pre-wrap break-words"
          phx-no-format
        ><%= if @highlight == :plain do %>{@old}<% else %><.stacked_segments segments={elem(@highlight, 1)} /><% end %></div>
        <div
          :if={@new not in [nil, ""]}
          class="px-2.5 py-1 bg-success/10 text-success whitespace-pre-wrap break-words"
          phx-no-format
        ><%= if @highlight == :plain do %>{@new}<% else %><.stacked_segments segments={elem(@highlight, 2)} /><% end %></div>
      <% end %>
    </div>
    <.cvss_changes old={@old} new={@new} class="mt-1.5" />
    """
  end

  defp word_diff_result(old, new) when is_binary(old) and is_binary(new), do: WordDiff.diff(old, new)

  defp word_diff_result(_old, _new), do: :stacked

  attr :segments, :list, required: true

  # Slash-value emphasis inside an already-tinted stacked row (CVSS
  # vectors): changed segments get a stronger patch of the row's own tint
  # so the one changed metric stands out of the near-identical pair.
  defp stacked_segments(assigns) do
    ~H"""
    <span :for={{kind, text} <- @segments} class={stacked_segment_class(kind)}>{text}</span>
    """
  end

  defp stacked_segment_class(:eq), do: nil
  defp stacked_segment_class(:del), do: "rounded-[3px] px-0.5 box-decoration-clone bg-error/25"
  defp stacked_segment_class(:ins), do: "rounded-[3px] px-0.5 box-decoration-clone bg-success/25"

  attr :paragraphs, :list, required: true

  defp merged_diff_body(assigns) do
    assigns = assign(assigns, :rows, fold_rows(assigns.paragraphs))

    ~H"""
    <%= for row <- @rows do %>
      <div
        :if={row.kind == :paragraph}
        class="px-2.5 py-1 whitespace-pre-wrap break-words text-base-content"
        phx-no-format
      ><.diff_segments segments={row.segments} /></div>

      <div :if={row.kind == :fold} id={row.id}>
        <button
          type="button"
          class="w-full border-y border-base-300/60 bg-base-content/2 px-2.5 py-1 text-left text-xs text-base-content/50 cursor-pointer select-none"
          phx-click={JS.toggle(to: "##{row.id}-content")}
        >
          <span class="font-mono">⋯</span> {row.count} unchanged paragraph{if row.count > 1, do: "s"}
        </button>
        <div
          id={"#{row.id}-content"}
          class="hidden px-2.5 py-1 whitespace-pre-wrap break-words text-base-content/70"
          phx-no-format
        ><.diff_segments :for={segments <- row.paragraphs} segments={segments} /></div>
      </div>
    <% end %>
    """
  end

  attr :segments, :list, required: true

  defp diff_segments(assigns) do
    ~H"""
    <span :for={{kind, text} <- @segments} class={diff_segment_class(kind)}>{text}</span>
    """
  end

  defp diff_segment_class(:eq), do: nil

  defp diff_segment_class(:del),
    do: "rounded-[3px] px-0.5 box-decoration-clone bg-error/15 text-error/85 line-through decoration-error/45"

  defp diff_segment_class(:ins), do: "rounded-[3px] px-0.5 box-decoration-clone bg-success/15 text-success"

  # Folds runs of unchanged paragraphs into a single toggle row when the
  # run is >= 2 long or touches the start/end (edge context is pure cost —
  # fold even a single one); a lone unchanged paragraph strictly between
  # two changed ones renders in place instead, since folding it saves one
  # paragraph and costs a click.
  defp fold_rows(paragraphs) do
    chunks = Enum.chunk_by(paragraphs, &elem(&1, 0))
    last_index = length(chunks) - 1

    chunks
    |> Enum.with_index()
    |> Enum.flat_map(fn {chunk, index} -> fold_chunk(chunk, index, last_index) end)
  end

  defp fold_chunk([{:changed, _} | _] = chunk, _index, _last_index) do
    Enum.map(chunk, fn {:changed, segments} -> %{kind: :paragraph, segments: segments} end)
  end

  defp fold_chunk([{:unchanged, _} | _] = chunk, index, last_index) do
    edge? = index == 0 or index == last_index

    if length(chunk) >= 2 or edge? do
      [fold_row(chunk)]
    else
      Enum.map(chunk, fn {:unchanged, segments} -> %{kind: :paragraph, segments: segments} end)
    end
  end

  defp fold_row(chunk) do
    %{
      kind: :fold,
      id: "fold-#{System.unique_integer([:positive])}",
      count: length(chunk),
      paragraphs: Enum.map(chunk, fn {:unchanged, segments} -> segments end)
    }
  end

  @doc """
  Renders an open (or resolved) suggestion inline, inside the section card it
  targets: author identity + field chip + timestamp, the old→new diff,
  reasoning, and an action row (Accept/Decline/Withdraw + a reply count that
  expands the proposal's comment thread). `id` anchors the rail's "Jump" link.
  """
  attr :id, :string, required: true
  attr :proposal, :any, required: true
  attr :old, :string, default: nil
  attr :new, :string, default: nil

  attr :tlp, :any,
    default: nil,
    doc: "`{old, new}` TLP markings, for a TLP suggestion; `old` is nil once it is resolved"

  attr :can_resolve, :boolean, default: false
  attr :own, :boolean, default: false
  attr :comments, :list, default: []
  slot :inner_block, doc: "raw payload for non-:set operations (insert/delete)"

  def suggestion_card(assigns) do
    ~H"""
    <div id={@id} class="rounded-lg border border-info/40 bg-info/5 p-3 text-sm scroll-mt-4">
      <div class="flex items-center gap-2">
        <.avatar_disc user={@proposal.author} variant={:b} />
        <.user_name user={@proposal.author} class="font-bold" />
        <span class="text-base-content/70">suggests</span>
        <span class="badge badge-sm badge-info badge-outline font-mono">
          {suggestion_target_field(@proposal)}
        </span>
        <.relative_timestamp
          at={@proposal.inserted_at}
          class="ml-auto shrink-0 text-xs text-base-content/50"
        />
      </div>

      <.tlp_diff :if={@tlp} old={elem(@tlp, 0)} new={elem(@tlp, 1)} />
      <.suggestion_diff :if={!@tlp and @proposal.operation == :set} old={@old} new={@new} />
      {render_slot(@inner_block)}

      <div :if={@proposal.reasoning} class="mt-2 text-base-content/80">
        <.markdown content={@proposal.reasoning} class="prose-xs" />
      </div>

      <div class="mt-2 flex items-center gap-2">
        <form
          :if={@proposal.state == :open and @can_resolve}
          phx-submit="resolve_proposal"
          id={"resolve-#{@proposal.id}"}
          class="flex items-center gap-1.5"
        >
          <input type="hidden" name="proposal_id" value={@proposal.id} />
          <button type="submit" name="decision" value="accept" class="btn btn-primary btn-xs">
            Accept
          </button>
          <.decline_control proposal_id={@proposal.id} />
        </form>
        <button
          :if={@proposal.state == :open and @own}
          class="link link-hover text-xs text-base-content/60"
          phx-click="withdraw_proposal"
          phx-value-id={@proposal.id}
        >
          Withdraw
        </button>
        <button
          :if={@comments != []}
          class="link link-hover ml-auto shrink-0 text-xs text-base-content/50"
          phx-click={JS.toggle(to: "#suggestion-#{@proposal.id}-thread")}
        >
          {length(@comments)} {if length(@comments) == 1, do: "reply", else: "replies"}
        </button>
      </div>

      <div id={"suggestion-#{@proposal.id}-thread"} class="hidden mt-2 border-t border-info/20 pt-2">
        <.activity_feed entries={
          Enum.map(@comments, fn comment ->
            %{
              kind: :comment,
              who: comment.author,
              at: comment.inserted_at,
              body: comment.body,
              markdown?: true
            }
          end)
        } />
      </div>
    </div>
    """
  end

  attr :old, Tlp, default: nil
  attr :new, Tlp, required: true

  defp tlp_diff(assigns) do
    ~H"""
    <div class="rounded-md border border-base-300 px-2.5 py-1.5 text-sm">
      <div class="flex flex-wrap items-center gap-2">
        <.tlp_chip
          :if={@old}
          label={@old.label}
          caveat={@old.caveat}
          info={false}
          class="line-through"
        />
        <.icon :if={@old} name="hero-arrow-right-mini" class="size-4 text-base-content/50" />
        <.tlp_chip label={@new.label} caveat={@new.caveat} info={false} />
      </div>
      <p class="mt-1 text-xs text-base-content/70">{Label.description(@new.label)}</p>
      <div
        :if={@old && @old.caveat && @old.caveat != @new.caveat}
        class="mt-1.5 rounded px-2 py-1 bg-error/10 text-error/80 line-through decoration-error/40 whitespace-pre-wrap break-words"
        phx-no-format
      >{@old.caveat}</div>
      <div
        :if={@new.caveat}
        class={[
          "mt-1.5 rounded px-2 py-1 whitespace-pre-wrap break-words",
          if(@old && @old.caveat == @new.caveat,
            do: "bg-base-200",
            else: "bg-success/10 text-success"
          )
        ]}
        phx-no-format
      >{@new.caveat}</div>
    </div>
    """
  end

  defp suggestion_target_field(%{operation: :set, target: :case, field_name: field}), do: "case.#{field}"

  defp suggestion_target_field(%{operation: :set, target: target, field_name: field}) do
    "#{target}.#{field}"
  end

  defp suggestion_target_field(%{operation: :insert, target: target}), do: "+ #{target}"
  defp suggestion_target_field(%{operation: :delete, target: target}), do: "− #{target}"

  # Decline requires a click before it offers the note input/confirm button —
  # not a permanently visible input. Plain JS show/hide; no server round trip
  # is needed to reveal a text field.
  attr :proposal_id, :string, required: true

  defp decline_control(assigns) do
    ~H"""
    <span id={"decline-#{@proposal_id}"} class="inline-flex items-center gap-1.5">
      <button
        type="button"
        class="btn btn-ghost btn-xs"
        phx-click={
          JS.hide(to: "#decline-#{@proposal_id} [data-decline-toggle]")
          |> JS.show(to: "#decline-#{@proposal_id} [data-decline-note]", display: "inline-block")
          |> JS.show(to: "#decline-#{@proposal_id} [data-decline-submit]", display: "inline-flex")
        }
        data-decline-toggle
      >
        Decline
      </button>
      <input
        type="text"
        name="resolution_note"
        placeholder="Note (optional)"
        class="input input-bordered input-xs hidden w-40"
        data-decline-note
      />
      <button
        type="submit"
        name="decision"
        value="decline"
        class="btn btn-ghost btn-xs hidden"
        data-decline-submit
      >
        Confirm decline
      </button>
    </span>
    """
  end

  @doc "Renders case markdown with prose styling."
  attr :content, :string, required: true
  attr :class, :any, default: nil

  # `to_display_html/1` sanitizes its output.
  # sobelow_skip ["XSS.Raw"]
  def markdown(assigns) do
    ~H"""
    <div class={["prose prose-sm max-w-none", @class]}>{raw(Markdown.to_display_html(@content))}</div>
    """
  end

  @doc """
  Renders a free-form vulnerability report payload, in the two shapes it
  arrives in.

  Reports carry an arbitrary map; only `"report"` is ever assumed. A string
  under that key is the body the reporter wrote and reads as Markdown, with
  whatever else the payload holds tucked into a disclosure beside it. A
  payload with no such body *is* the report, so it renders open — there would
  otherwise be nothing to show.

  The caller owns the disclosure: pass `toggle` to drive it from a LiveView
  (`expanded?` then says whether it is open), or leave it `nil` for a plain
  `<details>` that needs no state. `body_class` is the clamp.
  """
  attr :payload, :any, required: true
  attr :report_id, :string, required: true, doc: ~s(not `id` — storybook eats an `id` attr)
  attr :expanded?, :boolean, default: false
  attr :toggle, :string, default: nil, doc: "the event a click on the disclosure pushes"
  attr :body_class, :any, default: nil
  attr :json_class, :any, default: nil

  def report_payload(assigns) do
    body = report_body(assigns.payload)

    assigns =
      assign(assigns,
        body: body,
        json: if(body, do: payload_rest(assigns.payload), else: presence(assigns.payload)),
        # With no body lifted out of it, the payload is all the report says.
        always_open?: is_nil(body)
      )

    ~H"""
    <div :if={@body} class="codebox">
      <.markdown
        content={@body}
        class={["prose-xs rounded-lg border border-base-300 bg-base-100 px-3 py-2", @body_class]}
      />
      <.copy_button value={@body} label="Copy report Markdown" class="codebox-copy" />
    </div>

    <div :if={@json} class={[@body && "mt-2"]}>
      <div :if={not @always_open?} class="flex items-center gap-2">
        <button
          type="button"
          class="text-xs font-semibold text-base-content/60 hover:text-base-content cursor-pointer"
          phx-click={@toggle}
          phx-value-report_id={@report_id}
        >
          {if @expanded?, do: "Report payload ▴", else: "Report payload ▾"}
        </button>
        <.copy_button value={pretty_json(@payload)} label="Copy report JSON" />
      </div>
      <.code_block
        :if={@always_open? or @expanded?}
        source={pretty_json(@json)}
        class={["overflow-y-auto", not @always_open? && "mt-1.5", @json_class || "max-h-72"]}
      />
    </div>
    """
  end

  @doc """
  Renders one vulnerability report as a row of a `list_card`: who said what
  and when, where its cases stand, and the body they wrote.

  The caller adds what its audience may do with the report: `actions` beside
  the status, and the inner block at the foot of the row. The report's files
  render under the body when its `attachments` are loaded, as
  `attachment_list/1` needs them.
  """
  attr :report, :map,
    required: true,
    doc: "needs `:summary`, `:inserted_at`, `:report_json` and `cases` with `:state` and `:accepted_at`"

  attr :reporter?, :boolean, default: true, doc: "whether to name the reporter, from `:reporter`"
  attr :payload?, :boolean, default: true
  attr :payload_open?, :boolean, default: false
  attr :toggle, :string, default: nil, doc: "the event a click on the payload disclosure pushes"
  attr :rest, :global

  slot :actions, doc: "controls beside the status"
  slot :inner_block, doc: "content at the foot of the row"

  def report_row(assigns) do
    status = report_status(assigns.report)

    assigns =
      assign(assigns,
        status: status,
        open?: status in [:submitted, :triage],
        reporter: shown_reporter(assigns.report)
      )

    ~H"""
    <article
      class={["border-b border-base-300 last:border-0 px-4 py-3.5", not @open? && "bg-base-300/20"]}
      {@rest}
    >
      <div class="flex items-start justify-between gap-4">
        <div class="min-w-0">
          <h3 class={["font-semibold leading-snug", not @open? && "text-base-content/70"]}>
            {@report.summary}
          </h3>
          <div class="flex flex-wrap items-center gap-x-1.5 gap-y-0.5 mt-0.5 text-xs text-base-content/60">
            <%= case @reporter? && @reporter do %>
              <% {:user, user} -> %>
                <.user_badge user={user} class="items-center" name_class="text-base-content/60" />
                <span>·</span>
              <% {:handle, handle} -> %>
                <span class="font-mono">{handle}</span>
                <span>·</span>
              <% false -> %>
            <% end %>
            <.relative_timestamp at={@report.inserted_at} />
          </div>
        </div>

        <div class="flex items-center gap-3 shrink-0">
          <.state dot={report_dot_class(@status)} class={["text-sm", report_text_class(@status)]}>
            {report_status_label(@status)}
          </.state>
          {render_slot(@actions)}
        </div>
      </div>

      <%!-- Scroll-capped: one verbose report must not push every other row
            off the list. --%>
      <div :if={@payload?} class="mt-2.5">
        <.report_payload
          payload={@report.report_json}
          report_id={@report.id}
          expanded?={@payload_open?}
          toggle={@toggle}
          body_class="max-h-112 overflow-y-auto"
        />
      </div>

      <.attachment_list
        attachments={loaded(@report, :attachments)}
        list_id={"report-#{@report.id}-attachments"}
        subject={{:report, @report.id}}
        class="mt-2.5"
      />

      {render_slot(@inner_block)}
    </article>
    """
  end

  # Where a report stands, from the cases it led to.
  defp report_status(%{cases: cases}) do
    states = MapSet.new(cases, & &1.state)

    cond do
      Enum.any?(cases, & &1.accepted_at) -> :accepted
      MapSet.member?(states, :triage) -> :triage
      MapSet.member?(states, :submitted) -> :submitted
      true -> :closed
    end
  end

  # A report submitted by handle names its reporter by that handle until they
  # sign in. Neither the account nor a handle means the account went away.
  defp shown_reporter(%{reporter: %{display_name: _name} = user}), do: {:user, user}
  defp shown_reporter(%{reporter_username: nil}), do: {:user, nil}
  defp shown_reporter(%{reporter_username: username}), do: {:handle, to_string(username)}

  defp report_status_label(:submitted), do: "Submitted"
  defp report_status_label(:triage), do: "Under triage"
  defp report_status_label(:accepted), do: "Accepted"
  defp report_status_label(:closed), do: "Closed"

  defp report_dot_class(:submitted), do: "bg-warning"
  defp report_dot_class(:triage), do: "bg-info"
  defp report_dot_class(:accepted), do: "bg-success"
  defp report_dot_class(:closed), do: "bg-base-content/30"

  defp report_text_class(:submitted), do: "text-warning"
  defp report_text_class(:triage), do: "text-info"
  defp report_text_class(:accepted), do: "text-success"
  defp report_text_class(:closed), do: "text-base-content/50"

  defp report_body(%{"report" => body}) when is_binary(body), do: body
  defp report_body(_payload), do: nil

  defp payload_rest(payload), do: payload |> Map.delete("report") |> presence()

  # An empty payload has nothing to disclose; `{}` is not worth a codebox.
  defp presence(payload) when payload == %{} or is_nil(payload), do: nil
  defp presence(payload), do: payload

  # Jason, not the stdlib JSON module: only Jason has a pretty printer.
  defp pretty_json(value), do: Jason.encode!(value, pretty: true)

  @doc """
  The info-outlined "✎ Suggest: on/off" status pill — the band's toggle and,
  with `:explain`, the read-only variant shown above a card being edited in
  suggest mode.
  """
  attr :on?, :boolean, required: true
  attr :explain, :boolean, default: false
  attr :rest, :global

  def mode_pill(assigns) do
    ~H"""
    <span
      class={[
        "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-bold",
        if(@on?, do: "border-info bg-info/15 text-info", else: "border-info/40 text-info")
      ]}
      {@rest}
    >
      ✎ Suggest: {if @on?, do: "on", else: "off"}
      <span :if={@explain and @on?} class="font-normal">— your edits become proposals</span>
    </span>
    """
  end

  @doc """
  Renders one CVSS score of a case: the severity chip, the scenario it
  applies to, and the vector. The GENERAL scenario reads as "General". A
  long scenario is clamped to two lines, with the full text on hover. The
  vector toggles the metrics it encodes, in words (`cvss_breakdown/1`).
  """
  attr :row_id, :string,
    required: true,
    doc: "unique on the page; the breakdown's DOM id derives from it"

  attr :scenario, :string, required: true
  attr :vector, :string, default: nil, doc: "nil for a proposed vector that does not parse"
  attr :score, :float, default: nil

  def metric_summary(assigns) do
    assigns =
      assign(assigns, :general?, assigns.scenario == CaseMetric.general_scenario())

    ~H"""
    <div class="flex w-full min-w-0 items-start gap-3 text-left">
      <div class="w-28 shrink-0 pt-0.5">
        <.severity_chip score={@score} variant={:full} />
      </div>
      <div class="min-w-0 flex-1">
        <p
          class={[
            "text-sm leading-snug",
            if(@general?, do: "font-semibold", else: "line-clamp-2 break-words")
          ]}
          title={if not @general?, do: @scenario}
        >
          {if @general?, do: "General", else: @scenario}
        </p>
        <button
          :if={@vector}
          type="button"
          class="mt-0.5 flex w-full min-w-0 cursor-pointer items-center gap-1 text-left font-mono text-xs text-base-content/60 hover:text-base-content"
          title="Show the metrics in words"
          aria-controls={"#{@row_id}-breakdown"}
          phx-click={
            JS.toggle(to: "##{@row_id}-breakdown")
            |> JS.toggle_class("rotate-90", to: "##{@row_id}-caret")
          }
        >
          <span id={"#{@row_id}-caret"} class="shrink-0 transition-transform" aria-hidden="true">
            ▸
          </span>
          <span class="truncate">{@vector}</span>
        </button>
        <div :if={@vector} id={"#{@row_id}-breakdown"} class="hidden">
          <.cvss_breakdown vector={@vector} class="mt-2 mb-1" />
        </div>
      </div>
    </div>
    """
  end

  @doc """
  Renders the switch between editing the case directly and routing edits
  through suggestions, with a line saying what an edit does. On a frozen case
  suggesting is all there is, so the switch is locked on.
  """
  attr :id, :string, required: true
  attr :on?, :boolean, required: true
  attr :forced?, :boolean, default: false, doc: "whether the case is frozen for the actor"
  attr :class, :any, default: nil

  def suggest_toggle(assigns) do
    ~H"""
    <div
      id={@id}
      class={[
        "rounded-[var(--radius-field)] border px-2.5 py-2",
        if(@on?, do: "border-info/40 bg-info/5", else: "border-base-300"),
        @class
      ]}
    >
      <label class={[
        "flex items-center justify-between gap-2",
        if(@forced?, do: "cursor-not-allowed", else: "cursor-pointer")
      ]}>
        <span class={["whitespace-nowrap text-sm font-semibold", @on? && "text-info"]}>
          Suggest edits
        </span>
        <input
          type="checkbox"
          role="switch"
          class="toggle toggle-xs toggle-info"
          checked={@on?}
          disabled={@forced?}
          phx-click="toggle_suggest"
        />
      </label>
      <p class="mt-0.5 text-xs text-base-content/60">{suggest_note(@on?, @forced?)}</p>
    </div>
    """
  end

  defp suggest_note(_on?, true), do: "The case is frozen, so edits become suggestions."
  defp suggest_note(true, false), do: "Edits become suggestions."
  defp suggest_note(false, false), do: "Edits apply directly."

  @doc """
  Renders the affected source files of a package, each path followed by the
  modules and routines it contributes.
  """
  attr :files, :list, required: true, doc: "the package's `%ProgramFile{}` list"

  def program_files(assigns) do
    ~H"""
    <div class="text-[0.68rem] font-bold uppercase tracking-wider text-base-content/50 mb-1.5">
      Program files
    </div>
    <%!-- Inline text flow (not a flex row): path and chips wrap as one line
          of text, so every row breaks the same way regardless of path
          length. --%>
    <div :if={@files != []} class="space-y-1">
      <div :for={file <- @files} class="min-w-0 text-xs leading-6">
        <span class="font-mono text-base-content/70 break-all">{file.path}</span>
        <.mono_chip :for={name <- file.modules ++ file.routines} size={:small} class="ml-1">
          {name}
        </.mono_chip>
      </div>
    </div>
    <p :if={@files == []} class="text-sm text-base-content/60">
      No program files recorded.
    </p>
    """
  end

  @doc """
  What a proposal would do: the catalog entry a weakness or impact names, the
  row a removal targets, the raw JSON for anything else.

  `removing` is that targeted row, which only the caller can resolve.
  """
  attr :proposal, :any, required: true
  attr :removing, :any, default: nil, doc: "the row a :delete proposal targets"
  attr :class, :any, default: nil

  def proposal_payload(%{proposal: %{operation: :insert, target: target}} = assigns)
      when target in [:weakness, :impact] do
    assigns =
      assigns
      |> assign(:entry, catalog_entry(assigns.proposal))
      |> assign(:description, assigns.proposal.proposed_value["value"]["description_md"])

    ~H"""
    <p :if={@entry} class="mt-1 text-sm">
      <.catalog_link entry={@entry} />
    </p>
    <.markdown :if={@description} content={@description} class="mt-1 text-sm" />
    """
  end

  def proposal_payload(%{proposal: %{operation: :insert, target: :metric}} = assigns) do
    assigns = assign(assigns, :payload, assigns.proposal.proposed_value["value"] || %{})

    ~H"""
    <p class="mt-1 text-sm whitespace-pre-line">{@payload["scenario"]}</p>
    <p class="mt-1 font-mono text-xs break-all text-base-content/70">{@payload["cvss_v4"]}</p>
    <.cvss_breakdown vector={@payload["cvss_v4"]} class="mt-2" />
    """
  end

  def proposal_payload(%{proposal: %{operation: :delete}} = assigns) do
    assigns = assign(assigns, :entry, removed_entry(assigns.removing))

    ~H"""
    <p :if={@entry} class="mt-1 text-sm line-through decoration-error/40">
      <.catalog_link :if={@entry.url} entry={@entry} />
      <span :if={is_nil(@entry.url)} class="font-mono">{@entry.name}</span>
    </p>
    """
  end

  def proposal_payload(%{proposal: %{operation: operation, proposed_value: value}} = assigns)
      when operation != :set and not is_nil(value) do
    ~H"""
    <.code_block
      source={Jason.encode!(@proposal.proposed_value["value"], pretty: true)}
      class={@class}
    />
    """
  end

  def proposal_payload(assigns), do: ~H""

  attr :entry, :map, required: true

  defp catalog_link(assigns) do
    ~H"""
    <.link href={@entry.url} target="_blank" rel="noopener noreferrer" class="link font-mono">
      {@entry.id}
    </.link>
    {@entry.name}
    """
  end

  defp catalog_entry(%{target: :weakness, proposed_value: %{"value" => %{"cwe_id" => cwe_id}}}) do
    cwe_entry(cwe_id, with_name(Varsel.CWE.get_weakness(cwe_id)))
  end

  defp catalog_entry(%{target: :impact, proposed_value: %{"value" => %{"capec_id" => capec_id}}}) do
    capec_entry(capec_id, with_name(Varsel.CAPEC.get_attack_pattern(capec_id)))
  end

  defp catalog_entry(_proposal), do: nil

  defp with_name({:ok, %{name: name}}), do: name
  defp with_name({:error, _not_found}), do: nil

  defp removed_entry(%Varsel.Cases.CaseWeakness{} = weakness) do
    cwe_entry(weakness.cwe_id, catalog_name(weakness, :weakness))
  end

  defp removed_entry(%Varsel.Cases.CaseImpact{} = impact) do
    capec_entry(impact.capec_id, catalog_name(impact, :attack_pattern))
  end

  defp removed_entry(%Varsel.Cases.CaseReference{} = reference), do: %{id: nil, name: reference.url, url: nil}

  defp removed_entry(%Varsel.Cases.CaseCredit{} = credit), do: %{id: nil, name: credit.name, url: nil}

  defp removed_entry(%CaseMetric{} = metric), do: %{id: nil, name: metric.scenario, url: nil}

  defp removed_entry(%Varsel.Cases.AffectedPackage{} = package) do
    %{id: nil, name: "#{package.vendor} / #{package.product}", url: nil}
  end

  defp removed_entry(_row), do: nil

  defp catalog_name(row, key) do
    case Map.get(row, key) do
      %{name: name} -> name
      _not_loaded -> nil
    end
  end

  defp cwe_entry(id, name), do: entry("CWE", id, name, "https://cwe.mitre.org/data/definitions")

  defp capec_entry(id, name), do: entry("CAPEC", id, name, "https://capec.mitre.org/data/definitions")

  defp entry(prefix, id, name, base_url) do
    %{id: "#{prefix}-#{id}", name: name || "(not in catalog)", url: "#{base_url}/#{id}.html"}
  end

  @doc """
  Renders a settled suggestion: what it asked for, how it was resolved, and
  the note whoever resolved it left. Unlike `suggestion_card/1` this one is
  read-only — a resolved proposal has nothing left to accept or decline.
  """
  attr :proposal, :any, required: true

  def resolved_proposal_card(assigns) do
    ~H"""
    <div class="rounded-lg border border-base-300 bg-base-300/30 p-3 text-sm">
      <div class="flex items-center justify-between gap-2">
        <span class="font-semibold truncate">{proposal_summary(@proposal)}</span>
        <span class={["badge badge-sm shrink-0", proposal_badge_class(@proposal.state)]}>
          {@proposal.state}
        </span>
      </div>

      <.proposal_payload proposal={@proposal} class="mt-1 max-h-96" />

      <div :if={@proposal.reasoning} class="mt-1 text-base-content/80">
        <.markdown content={@proposal.reasoning} class="prose-xs" />
      </div>

      <p class="mt-1 text-xs text-base-content/60">
        by <.user_name user={@proposal.author} /> · {relative_time(@proposal.inserted_at)}
        <span :if={@proposal.resolved_by}>
          · resolved by <.user_name user={@proposal.resolved_by} />
        </span>
      </p>

      <p :if={@proposal.resolution_note} class="mt-1 text-xs text-base-content/60 italic">
        {@proposal.resolution_note}
      </p>
    </div>
    """
  end

  defp proposal_summary(proposal) do
    target = proposal.target |> to_string() |> String.replace("_", " ")

    case proposal.operation do
      :set -> "set #{target}.#{proposal.field_name}"
      :insert -> "add #{target}"
      :delete -> "remove #{target}"
    end
  end

  defp proposal_badge_class(:open), do: "badge-warning"
  defp proposal_badge_class(:accepted), do: "badge-success"
  defp proposal_badge_class(:declined), do: "badge-error"
  defp proposal_badge_class(_other), do: "badge-ghost"

  @doc """
  Renders the row that closes an edit: commit, abandon, and — while
  suggesting — the reasoning carried onto the suggestion.

  What the buttons say and how the commit is styled follow `mode`, since a
  suggestion is a different act from an edit. `cancel` names the event
  abandoning it, which is the caller's to handle.
  """
  attr :mode, :atom, required: true, values: [:view, :edit, :propose]
  attr :cancel, :string, required: true, doc: "the event abandoning the edit"

  def edit_actions(assigns) do
    ~H"""
    <div class="flex items-end gap-2 mt-4">
      <button
        type="submit"
        class={[
          "btn btn-sm",
          if(@mode == :propose, do: "btn-info text-info-content", else: "btn-primary")
        ]}
      >
        {if @mode == :propose, do: "Suggest changes", else: "Save changes"}
      </button>
      <button type="button" class="btn btn-eef-quiet btn-sm" phx-click={@cancel}>
        Cancel
      </button>
      <input
        :if={@mode == :propose}
        type="text"
        name="reasoning"
        placeholder="Reasoning (attached to the suggestion, optional)"
        class="input input-bordered input-sm flex-1"
      />
    </div>
    """
  end

  @doc """
  Renders the rider above an open editor saying the edits will become
  suggestions. Renders nothing outside propose mode.
  """
  attr :mode, :atom, required: true, values: [:view, :edit, :propose]

  def edit_mode_notice(assigns) do
    ~H"""
    <div class="flex justify-end mb-2">
      <.mode_pill :if={@mode == :propose} on?={true} explain={true} />
    </div>
    """
  end

  @doc """
  Renders what a row's proposals have made of it: proposed for a row that only
  a suggestion puts there, removal proposed for one a suggestion would take
  away. A row no suggestion touches renders nothing.
  """
  attr :row_id, :any, required: true, doc: "the row's id, looked up in the marks"
  attr :marks, :map, required: true, doc: "%{phantom: MapSet, deleted: MapSet}"

  def proposal_marks(assigns) do
    ~H"""
    <span :if={@row_id in @marks.phantom} class="badge badge-info badge-xs">proposed</span>
    <span :if={@row_id in @marks.deleted} class="badge badge-error badge-xs">
      removal proposed
    </span>
    """
  end

  @doc """
  Renders what can still be done to a row: edit it, or remove it. A row a
  suggestion already covers offers neither — its marks say so instead — and
  neither does a case being read rather than worked on.

  `noun` names the thing in the confirm ("Remove this channel?"), and `edit`
  labels the way in, which the dense editor spells as a caret. Both buttons
  push their event with the row's `type` and `id`, for the caller to handle.
  """
  attr :row_id, :any, required: true
  attr :type, :string, required: true, doc: ~s(the child type, e.g. "channel")
  attr :noun, :string, required: true, doc: ~s(what the confirm calls it, e.g. "channel")
  attr :mode, :atom, required: true, values: [:view, :edit, :propose]
  attr :marks, :map, required: true
  attr :edit_label, :string, default: "Edit"

  def row_actions(assigns) do
    ~H"""
    <span
      :if={@mode != :view and @row_id not in @marks.phantom and @row_id not in @marks.deleted}
      class="contents"
    >
      <button
        class="link link-hover text-primary text-xs"
        phx-click="edit_child"
        phx-value-type={@type}
        phx-value-id={@row_id}
      >
        {@edit_label}
      </button>
      <button
        class="link link-hover text-xs text-base-content/50 hover:text-error ml-2"
        phx-click="remove_child"
        phx-value-type={@type}
        phx-value-id={@row_id}
        data-confirm={
          if @mode == :propose,
            do: "Propose removing this #{@noun}?",
            else: "Remove this #{@noun}?"
        }
      >
        {if @mode == :propose, do: "Propose removal", else: "Remove"}
      </button>
    </span>
    """
  end

  @doc """
  Renders the small heading above a part of a card, with whatever adds to it
  along the same line.

  The `actions` slot is the caller's — some parts add through a plain button,
  the affected list through a menu of package kinds.
  """
  attr :title, :string, required: true
  attr :level, :atom, default: :h4, values: [:h2, :h4], doc: "the heading rank it takes"

  slot :actions

  def card_section_header(assigns) do
    ~H"""
    <div class="flex items-center justify-between mb-1">
      <h2
        :if={@level == :h2}
        class="text-[0.68rem] font-bold uppercase tracking-wider text-base-content/60"
      >
        {@title}
      </h2>
      <h4
        :if={@level == :h4}
        class="text-[0.68rem] font-bold uppercase tracking-wider text-base-content/50"
      >
        {@title}
      </h4>
      {render_slot(@actions)}
    </div>
    """
  end

  @doc """
  Renders the record's readiness as a checklist: one row per check that
  passed, one per finding that has not.

  Each row is a map of `:ok`, `:text` and an optional `:section` — the part of
  the workspace that fixes it. The `jump` slot renders per row that names one,
  since where the link goes and what dismissing the preview does are both the
  caller's.
  """
  attr :rows, :list, required: true

  slot :jump, doc: "the way to the section a finding points at" do
    attr :section, :string
  end

  def validation_checklist(assigns) do
    ~H"""
    <ul class="text-[0.79rem]">
      <li :for={row <- @rows} class="flex items-center gap-2 py-1 text-base-content/70">
        <span :if={row.ok} class="shrink-0 font-bold text-success">✓</span>
        <span :if={!row.ok} class="shrink-0 font-bold text-warning">✗</span>
        <span class="min-w-0">{row.text}</span>
        <span :if={row.section} class="ml-auto shrink-0">{render_slot(@jump, row)}</span>
      </li>
    </ul>
    """
  end

  @doc """
  Renders a case's written content at rest: what the vulnerability is,
  followed by the sections that say what to do about it.

  Each of `configurations`, `workarounds`, `solutions`, `technical_analysis`
  and `proof_of_concept` appears only when the case has something to say
  there, under its own heading.

  `affected_summary` is the "This issue affects …" sentence the published
  record appends to the description. It is shown here, muted and labelled, so
  an author can see what the reader will get without being able to edit it —
  and so nobody writes it a second time by hand.

  `internal_notes` is the one part of this panel that never reaches the
  record, so it renders last, collapsed, and marked as internal — a plain
  `<details>`, since nothing here needs LiveView state.
  """
  attr :description, :string, default: nil
  attr :date_public, DateTime, default: nil
  attr :affected_summary, :string, default: nil
  attr :configurations, :string, default: nil
  attr :workarounds, :string, default: nil
  attr :solutions, :string, default: nil
  attr :technical_analysis, :string, default: nil
  attr :proof_of_concept, :string, default: nil
  attr :internal_notes, :string, default: nil

  def case_content(assigns) do
    ~H"""
    <div class="space-y-4">
      <.markdown :if={@description} content={@description} />
      <p :if={is_nil(@description)} class="text-base-content/60">No description yet.</p>

      <p :if={@date_public} id="case-date-public" class="text-sm text-base-content/70">
        <span class="font-semibold">Publicly disclosed</span>
        <time datetime={DateTime.to_iso8601(@date_public)}>
          {Calendar.strftime(@date_public, "%Y-%m-%d %H:%M:%S UTC")}
        </time>
      </p>

      <div :if={@affected_summary} class="rounded border border-base-300/70 bg-base-200/40 p-3">
        <p class="mb-1 text-[0.62rem] font-bold uppercase tracking-wide text-base-content/50">
          appended on publish
        </p>
        <p class="text-sm text-base-content/70">{@affected_summary}</p>
      </div>

      <div :for={
        {label, content} <- [
          {"Configurations", @configurations},
          {"Workarounds", @workarounds},
          {"Solutions", @solutions},
          {"Technical analysis", @technical_analysis},
          {"Proof of concept", @proof_of_concept}
        ]
      }>
        <div :if={content}>
          <h3 class="text-sm font-semibold text-base-content/70 mb-1">{label}</h3>
          <.markdown content={content} />
        </div>
      </div>

      <details :if={@internal_notes} class="rounded border border-dashed border-base-300 p-2">
        <summary class="cursor-pointer text-[0.62rem] font-bold uppercase tracking-wide text-base-content/50">
          internal notes — never published
        </summary>
        <.markdown content={@internal_notes} class="mt-2" />
      </details>
    </div>
    """
  end
end
