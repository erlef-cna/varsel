# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseRecordLive do
  @moduledoc """
  The rendered side of a case: the CVE tab, the OSV tab, the Advisory tab
  that writes the record's prose up as one markdown document, and the
  Publication tab that validates the record and publishes it.

  Each tab shows the record as it renders now, rendered once on mount and
  again on request. A case with a published record also offers a diff
  against it, at the CVE and OSV tabs' `/diff` routes.
  """
  use VarselWeb, :live_view

  import VarselWeb.CaseComponents, only: [case_header: 1, validation_checklist: 1]
  import VarselWeb.CveView, only: [upstream_cve_notice: 1]

  alias Varsel.Cases
  alias Varsel.Cases.Case.Calculations.Preview.Diff
  alias Varsel.CVE.Advisory
  alias Varsel.CVE.OwnContainer
  alias VarselWeb.CaseLifecycle
  alias VarselWeb.CveView

  # The Publication tab is the one that states the validation verdict, so it
  # is the only one that pays for it.
  @preview_loads %{
    cve: [:preview],
    osv: [:preview],
    advisory: [:preview],
    publication: [:preview, :validation]
  }

  @impl Phoenix.LiveView
  def mount(%{"id" => id}, _session, socket) do
    socket =
      socket
      |> assign(
        preview: :loading,
        validation: nil,
        diffs: %{},
        advisory_sections: Advisory.keys()
      )
      |> assign_tab()
      |> CaseLifecycle.mount(id,
        load: [:cve_id, :cve_record],
        after_fetch: &after_fetch/2,
        marks_read: [:record_drifted]
      )
      |> render_preview()

    {:ok, socket}
  end

  defp after_fetch(case_record, socket) do
    assign(socket, page_title: case_record.title || "Case")
  end

  @impl Phoenix.LiveView
  def handle_params(_params, _uri, socket) do
    {:noreply, socket |> assign_tab() |> maybe_start_diff()}
  end

  @impl Phoenix.LiveView
  def handle_event("render", _params, socket) do
    {:noreply, render_preview(socket)}
  end

  def handle_event("advisory_sections", params, socket) do
    included = for key <- Advisory.keys(), params[to_string(key)] == "true", do: key
    {:noreply, assign(socket, advisory_sections: included)}
  end

  # Publishing refreshes derivations (git fetches); run it off the LiveView.
  def handle_event("lifecycle", %{"action" => "publish"}, socket) do
    %{case_record: case_record, current_user: actor} = socket.assigns

    {:noreply,
     socket
     |> put_flash(:info, "Publishing — rendering and validating the record…")
     |> start_async(:publish, fn -> Cases.publish_case(case_record, actor: actor) end)}
  end

  def handle_event("republish", _params, socket) do
    %{case_record: case_record, current_user: actor} = socket.assigns

    {:noreply,
     socket
     |> put_flash(:info, "Republishing — rendering and validating the record…")
     |> start_async(:republish, fn -> Cases.republish_case(case_record, actor: actor) end)}
  end

  @impl Phoenix.LiveView
  def handle_async(:preview, {:ok, {:error, error}}, socket) do
    {:noreply,
     socket
     |> assign(preview: nil, validation: nil)
     |> put_flash(:error, "Rendering failed: #{errors_to_string(error)}")}
  end

  def handle_async(:preview, {:ok, {:ok, case_record}}, socket) do
    validation =
      case case_record.validation do
        %Ash.NotLoaded{} -> nil
        validation -> validation
      end

    {:noreply, assign(socket, preview: case_record.preview, validation: validation)}
  end

  def handle_async(:preview, {:exit, _reason}, socket) do
    {:noreply,
     socket
     |> assign(preview: nil, validation: nil)
     |> put_flash(:error, unexpected_error())}
  end

  def handle_async(:publish, {:ok, result}, socket) do
    socket =
      case result do
        {:ok, _case_record} -> put_flash(socket, :info, "Publish handed to MITRE.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  def handle_async(:publish, {:exit, _reason}, socket) do
    {:noreply, put_flash(socket, :error, unexpected_error())}
  end

  def handle_async(:republish, {:ok, {:ok, _case_record}}, socket) do
    {:noreply,
     socket
     |> put_flash(:info, "Republish handed to MITRE.")
     |> assign(diffs: %{})
     |> maybe_start_diff()}
  end

  def handle_async(:republish, {:ok, {:error, error}}, socket) do
    {:noreply, put_flash(socket, :error, errors_to_string(error))}
  end

  def handle_async(:republish, {:exit, _reason}, socket) do
    {:noreply, put_flash(socket, :error, unexpected_error())}
  end

  def handle_async({:diff, tab}, {:ok, {:ok, lines}}, socket) do
    {:noreply, assign(socket, diffs: Map.put(socket.assigns.diffs, tab, lines))}
  end

  def handle_async({:diff, tab}, {:ok, {:error, error}}, socket) do
    {:noreply,
     socket
     |> assign(diffs: Map.delete(socket.assigns.diffs, tab))
     |> put_flash(:error, "Diff failed: #{errors_to_string(error)}")}
  end

  def handle_async({:diff, tab}, {:exit, _reason}, socket) do
    {:noreply,
     socket
     |> assign(diffs: Map.delete(socket.assigns.diffs, tab))
     |> put_flash(:error, unexpected_error())}
  end

  ## ----------------------------------------------------------------- helpers

  # The static render has no case to render yet when the mount redirected.
  defp render_preview(%{assigns: %{case_record: %{} = case_record}} = socket) do
    actor = socket.assigns.current_user
    load = Map.fetch!(@preview_loads, socket.assigns.tab)

    if connected?(socket) do
      socket
      |> assign(preview: :loading, diffs: %{})
      |> start_async(:preview, fn ->
        Cases.get_case(case_record.id, load: load, actor: actor)
      end)
      |> maybe_start_diff()
    else
      socket
    end
  end

  defp render_preview(socket), do: socket

  defp assign_tab(socket) do
    {tab, view} =
      case socket.assigns.live_action do
        :cve_diff -> {:cve, :diff}
        :osv_diff -> {:osv, :diff}
        tab -> {tab, :record}
      end

    assign(socket, tab: tab, view: view)
  end

  # A diff (against what is published) is computed lazily the first time it
  # is shown.
  defp maybe_start_diff(%{assigns: %{view: :diff, tab: tab, diffs: diffs}} = socket) do
    if connected?(socket) and not Map.has_key?(diffs, tab),
      do: start_diff(socket, tab),
      else: socket
  end

  defp maybe_start_diff(socket), do: socket

  defp start_diff(socket, tab) do
    %{case_record: case_record, current_user: actor} = socket.assigns

    socket
    |> assign(diffs: Map.put(socket.assigns.diffs, tab, :loading))
    |> start_async({:diff, tab}, fn ->
      # Both sides come from calculations loaded under the actor, so the diff is
      # as authorized as the page load.
      with {:ok, case_record} <-
             Cases.get_case(case_record.id,
               load: [:preview, :published_container, :published_osv],
               actor: actor
             ) do
        {:ok, diff_lines(tab, case_record)}
      end
    end)
  end

  defp diff_lines(:cve, case_record) do
    Diff.lines(
      case_record.published_container || %{},
      OwnContainer.get(case_record.preview.cve_record)
    )
  end

  defp diff_lines(:osv, case_record) do
    Diff.lines(case_record.published_osv || %{}, case_record.preview.osv_record || %{})
  end

  # An amendment: the backing CVE record already carries this CNA's published
  # container, so publishing pushes an update and a diff against it is
  # meaningful.
  defp amendment?(%{cve_record: %{cve_json: %{} = cve_json}}), do: OwnContainer.get(cve_json) != nil

  defp amendment?(_case_record), do: false

  # The +/- prefixes make the joined text valid diff syntax, so the
  # code_block's Lumis "diff" grammar colors the lines.
  defp diff_line_text({:del, line}), do: "- " <> line
  defp diff_line_text({:ins, line}), do: "+ " <> line
  defp diff_line_text({:eq, line}), do: "  " <> line
  defp diff_line_text({:skip, count}), do: "  ⋯ #{count} unchanged lines"

  # The stand-in record of a RESERVED upstream CVE carries no upstream text.
  defp upstream_summary(%{upstream_cve_reserved: false}, %{cve_record: %{} = cve_record}),
    do: CveView.upstream_summary(cve_record) || %{}

  defp upstream_summary(_case_record, _preview), do: %{}

  # Jason, not the stdlib JSON module: only Jason has a pretty printer.
  defp pretty_json(value), do: Jason.encode!(value, pretty: true)

  ## ------------------------------------------------------------------ render

  @impl Phoenix.LiveView
  def render(assigns) do
    ~H"""
    <Layouts.app
      flash={@flash}
      current_user={@current_user}
      current_path={@current_path}
      system_messages={@system_messages}
      socket={@socket}
    >
      <.case_header
        case_record={@case_record}
        public_href={CaseLifecycle.public_cve_href(@case_record)}
        tabs={CaseLifecycle.tabs(@case_record)}
        active={@tab}
      >
        <:actions>
          <CaseLifecycle.lifecycle_actions
            case_record={@case_record}
            current_user={@current_user}
            active_tab={@tab}
          />
        </:actions>
      </.case_header>

      <.page_container>
        <.upstream_cve_notice
          :if={@tab == :cve and @case_record.upstream_cve}
          id="upstream-cve"
          class="mb-4"
          cve_id={@case_record.cve_id}
          {upstream_summary(@case_record, @preview)}
        >
          <span :if={@case_record.upstream_cve_reserved}>
            The ID is still RESERVED at MITRE, so the record below holds a stand-in for the
            upstream CNA's container. Publishing waits until its CNA publishes the CVE.
          </span>
          <span :if={!@case_record.upstream_cve_reserved}>
            This CNA's container is the ADP entry with its orgId in containers.adp.
            Publishing puts it into the stored record and sends nothing to MITRE.
          </span>
        </.upstream_cve_notice>

        <.record_pane
          :if={@tab == :cve}
          loading={@preview == :loading}
          record={if(is_map(@preview), do: @preview.cve_record)}
          amendment={amendment?(@case_record)}
          view={@view}
          record_path={~p"/cases/#{@case_record.id}/cve"}
          diff_path={~p"/cases/#{@case_record.id}/cve/diff"}
          diff={@diffs[:cve]}
          can_republish?={
            @view == :diff and Cases.can_republish_case?(@current_user, @case_record, validate?: true)
          }
        />

        <.record_pane
          :if={@tab == :osv}
          loading={@preview == :loading}
          record={if(is_map(@preview), do: @preview.osv_record)}
          amendment={amendment?(@case_record)}
          view={@view}
          record_path={~p"/cases/#{@case_record.id}/osv"}
          diff_path={~p"/cases/#{@case_record.id}/osv/diff"}
          diff={@diffs[:osv]}
          can_republish?={
            @view == :diff and Cases.can_republish_case?(@current_user, @case_record, validate?: true)
          }
        >
          <p :if={is_map(@preview)} class="text-sm text-base-content/60">
            No OSV record: {@preview.osv_status}
          </p>
        </.record_pane>

        <.advisory_pane
          :if={@tab == :advisory}
          loading={@preview == :loading}
          container={if(is_map(@preview), do: OwnContainer.get(@preview.cve_record))}
          included={@advisory_sections}
        />

        <.publication_pane
          :if={@tab == :publication}
          case_record={@case_record}
          current_user={@current_user}
          preview={@preview}
          validation={@validation}
        />
      </.page_container>

      <CaseLifecycle.lifecycle_modal
        case_record={@case_record}
        current_user={@current_user}
        modal={@lifecycle_modal}
      />
    </Layouts.app>
    """
  end

  attr :loading, :boolean, required: true

  defp render_link(assigns) do
    ~H"""
    <button class="link link-hover text-xs text-primary" phx-click="render" disabled={@loading}>
      {if @loading, do: "Rendering…", else: "Re-render"}
    </button>
    """
  end

  attr :loading, :boolean, required: true
  attr :record, :map, required: true, doc: "the rendered document, nil while absent"
  attr :amendment, :boolean, required: true
  attr :view, :atom, required: true, values: [:record, :diff]
  attr :record_path, :string, required: true
  attr :diff_path, :string, required: true
  attr :diff, :any, required: true, doc: "nil until requested, :loading, or the diff lines"
  attr :can_republish?, :boolean, required: true
  slot :inner_block, doc: "shown instead of the document when there is none"

  defp record_pane(assigns) do
    ~H"""
    <div class="space-y-3">
      <div class="flex items-center justify-between gap-3">
        <div :if={@amendment} class="join">
          <.link
            :for={
              {view, label, path} <- [
                {:record, "Record", @record_path},
                {:diff, "Diff to published", @diff_path}
              ]
            }
            patch={path}
            class={[
              "join-item btn btn-xs",
              if(@view == view,
                do: "btn-primary",
                else: "bg-base-200 text-base-content/80 border-base-300 hover:bg-base-300"
              )
            ]}
          >
            {label}
          </.link>
        </div>
        <div class="ml-auto"><.render_link loading={@loading} /></div>
      </div>

      <div :if={@view == :record}>
        <p :if={@loading} class="text-sm text-base-content/60">Rendering…</p>
        <.code_block :if={@record} source={pretty_json(@record)} />
        <%= if not @loading and is_nil(@record) do %>
          {render_slot(@inner_block)}
        <% end %>
      </div>

      <div :if={@view == :diff}>
        <p :if={@diff == :loading} class="text-sm text-base-content/60">Diffing…</p>
        <div :if={is_list(@diff)} class="space-y-2">
          <p :if={not Diff.changed?(@diff)} class="text-sm text-base-content/60">
            No changes against the published record.
          </p>
          <.code_block
            :if={Diff.changed?(@diff)}
            source={Enum.map_join(@diff, "\n", &diff_line_text/1)}
            language="diff"
          />
          <button
            :if={@can_republish? and Diff.changed?(@diff)}
            id="republish"
            type="button"
            class="btn btn-sm btn-eef"
            phx-click="republish"
            data-confirm="Push these changes to the published record?"
          >
            Republish
          </button>
        </div>
      </div>
    </div>
    """
  end

  attr :loading, :boolean, required: true
  attr :container, :map, required: true, doc: "this CNA's rendered container, nil while absent"
  attr :included, :list, required: true, doc: "the Advisory section keys to render"

  defp advisory_pane(assigns) do
    assigns =
      assign(
        assigns,
        :markdown,
        assigns.container && Advisory.render(assigns.container, assigns.included)
      )

    ~H"""
    <div class="space-y-3">
      <div class="flex items-start justify-between gap-3">
        <form
          id="advisory-sections"
          phx-change="advisory_sections"
          class="flex flex-wrap gap-x-4 gap-y-1"
        >
          <label
            :for={{key, heading} <- Advisory.sections()}
            class="flex items-center gap-2 text-sm cursor-pointer"
          >
            <input type="hidden" name={key} value="false" />
            <input
              type="checkbox"
              name={key}
              value="true"
              checked={key in @included}
              class="checkbox checkbox-xs"
            />
            {heading}
          </label>
        </form>
        <div class="ml-auto"><.render_link loading={@loading} /></div>
      </div>

      <p :if={@loading} class="text-sm text-base-content/60">Rendering…</p>
      <.code_block
        :if={@markdown && @markdown != ""}
        source={@markdown}
        language="markdown"
        class="whitespace-pre-wrap"
      />
      <p :if={@markdown == ""} class="text-sm text-base-content/60">
        None of the included sections has any text yet.
      </p>
    </div>
    """
  end

  attr :case_record, :map, required: true
  attr :current_user, :map, required: true
  attr :preview, :any, required: true
  attr :validation, :any, required: true

  defp publication_pane(assigns) do
    ~H"""
    <div class="space-y-4">
      <.panel>
        <:title>Validation</:title>
        <:actions><.render_link loading={@preview == :loading} /></:actions>
        <p :if={@preview == :loading} class="text-sm text-base-content/60">Rendering…</p>
        <div :if={is_map(@preview)}>
          <.validation_checklist rows={validation_rows(@preview, @validation)}>
            <:jump :let={row}>
              <.link
                navigate={~p"/cases/#{@case_record.id}" <> "#" <> row.section}
                class="link link-hover text-xs text-primary"
              >
                Go to {row.section}
              </.link>
            </:jump>
          </.validation_checklist>
          <p :if={@preview.overrides_applied != []} class="mt-3 text-xs text-base-content/50">
            Overrides applied: {Enum.join(@preview.overrides_applied, ", ")}
          </p>
        </div>
      </.panel>

      <div :if={is_map(@preview)} class="flex flex-wrap items-center gap-3">
        <button
          :if={Cases.can_publish_case?(@current_user, @case_record, validate?: true)}
          class={["btn btn-sm btn-eef", blocker_count(@preview, @validation) > 0 && "opacity-45"]}
          disabled={blocker_count(@preview, @validation) > 0}
          phx-click="lifecycle"
          phx-value-action="publish"
          data-confirm="Publish this case?"
        >
          Publish
        </button>
        <span :if={blocker_count(@preview, @validation) > 0} class="text-xs text-base-content/50">
          {blocker_note(blocker_count(@preview, @validation), @case_record.state)}
        </span>
      </div>
    </div>
    """
  end

  # One row per validation check (✓ when its validator produced no errors)
  # followed by one row per render blocker; the ✗ rows are what the
  # blocker count refers to.
  @validators [schema: "CVE record schema", cvelint: "cvelint", hex: "Hex packages exist"]

  defp validation_rows(preview, validation) do
    errors = (validation && validation.errors) || []
    {eef_errors, catalog_errors} = Enum.split_with(errors, &(&1.source == :eef))

    # Each validator shows a ✓ pass row or one ✗ row per finding; EEF policy
    # errors and render blockers each get their own ✗ row. Every ✗ links to the
    # section that fixes it when we can map the finding to one.
    validator_rows(catalog_errors) ++
      Enum.map(eef_errors, &%{ok: false, text: &1.message, section: error_section(&1)}) ++
      Enum.map(preview.blockers, fn blocker ->
        %{ok: false, text: blocker, section: blocker_section(blocker)}
      end)
  end

  defp validator_rows(errors) do
    Enum.flat_map(@validators, fn {source, label} ->
      case Enum.filter(errors, &(&1.source == source)) do
        [] ->
          [%{ok: true, text: label, section: nil}]

        failures ->
          Enum.map(
            failures,
            &%{ok: false, text: "#{label}: #{&1.message}", section: error_section(&1)}
          )
      end
    end)
  end

  # The workspace section a validation finding's code points at: cvelint
  # (github.com/mprpic/cvelint ruleset) and EEF policy codes. A finding whose
  # code we don't map (or that has no code) renders without a link.
  @section_by_code [
                     {"references", ~w(E001 E002 E010 E017)},
                     {"affected", ~w(E006 E007 E008 E009 E011 E013 E014 HEX001 EEF007 EEF008 EEF009)},
                     {"summary", ~w(E003 E004 E016 E019 E020 EEF001)},
                     {"severity", ~w(E005 E018 EEF002)},
                     {"weaknesses", ~w(EEF004)},
                     {"impacts", ~w(EEF005)}
                   ]
                   |> Enum.flat_map(fn {section, codes} -> Enum.map(codes, &{&1, section}) end)
                   |> Map.new()

  defp error_section(%{code: code}), do: Map.get(@section_by_code, code)

  defp blocker_count(preview, validation), do: Enum.count(validation_rows(preview, validation), &(not &1.ok))

  defp blocker_note(count, state) do
    noun = if count == 1, do: "blocker", else: "blockers"
    clause = if state == :approved, do: "blocking publish", else: "resolves after approval"
    "#{count} #{noun} · #{clause}"
  end

  # Maps a render blocker to the workspace section that fixes it; nil when
  # the fix is a band action (e.g. assigning a CVE ID), not a section.
  defp blocker_section(blocker) do
    cond do
      blocker =~ "CVE ID" -> nil
      blocker =~ "CVSS" -> "severity"
      blocker =~ "title" or blocker =~ "description" -> "summary"
      blocker =~ "reference" -> "references"
      true -> "affected"
    end
  end
end
