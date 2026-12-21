# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseDetailLive do
  @moduledoc """
  The case workspace: edit case content, manage affected packages (channels
  and version boundary facts), references, credits and classifications,
  review proposals, read and react to the newest comments, and walk the
  lifecycle. The rendered record lives on the other tabs, see
  `VarselWeb.CaseRecordLive`.

  Content edits follow the content freeze (draft/review only); lifecycle
  decisions are POC-only — the same policies the API enforces, mirrored here
  only to hide dead buttons. Child rows are added and edited through one modal
  `AshPhoenix.Form` at a time, affected packages included, so every edit in the
  workspace works the same way. Per-row actions stay raw.
  """
  use VarselWeb, :live_view

  import VarselWeb.CaseComponents
  import VarselWeb.CaseFormComponents

  import VarselWeb.UserComponents,
    only: [avatar_disc: 1, user_name: 1, user_picker: 1]

  alias Phoenix.HTML.Form
  alias Varsel.Accounts
  alias Varsel.Cases
  alias Varsel.Cases.AffectedPackage
  alias Varsel.Cases.Case.Tlp
  alias Varsel.Cases.Case.Tlp.Label
  alias Varsel.Cases.CaseCredit
  alias Varsel.Cases.CaseImpact
  alias Varsel.Cases.CaseMetric
  alias Varsel.Cases.CaseReference
  alias Varsel.Cases.CaseWeakness
  alias Varsel.Cases.ChildParams
  alias Varsel.Cases.Derivation.Display
  alias Varsel.Cases.PackageChannel
  alias Varsel.Cases.Projection
  alias Varsel.Cases.Proposal.Build
  alias Varsel.Cases.Readiness
  alias Varsel.Cases.VersionEvent
  alias Varsel.Predisclosure
  alias Varsel.Predisclosure.Selector
  alias Varsel.Types.CVSS
  alias VarselWeb.AffectedComponents
  alias VarselWeb.CaseLifecycle
  alias VarselWeb.CveView

  @case_loads [
    :cve_id,
    :cve_record,
    :affected_summary,
    :derivation_state,
    :derivation_cached_at,
    :derived_references,
    # :avatar_url wherever a user is drawn as an avatar disc, :display_name
    # wherever one is named.
    assignments: [user: [:avatar_url, :display_name]],
    invites: [],
    references: [],
    credits: [user: [:avatar_url, :display_name]],
    weaknesses: [weakness: [:cwe_id, :name]],
    impacts: [attack_pattern: [:capec_id, :name]],
    metrics: [],
    proposals: [author: [:avatar_url, :display_name], resolved_by: [:display_name]],
    affected_packages: [:derivation_state, channels: [:purl], version_events: []],
    comments: [
      author: [:avatar_url, :display_name],
      reactions: [user: [:display_name]],
      attachments: [:filename, :content_type, :byte_size]
    ]
  ]

  # Modal child-form registry: UI type -> resource + labels. Every resource
  # has an :add create action (overridable via `create_action` for the
  # well-known-product presets); those with `edit?` also have an :edit update.
  @children %{
    "package" => %{
      resource: AffectedPackage,
      title: "affected package",
      edit?: true,
      target: :affected_package
    },
    "package_otp" => %{
      resource: AffectedPackage,
      create_action: :add_otp,
      preset: :otp,
      title: "Erlang/OTP package",
      edit?: false,
      target: :affected_package
    },
    "package_elixir" => %{
      resource: AffectedPackage,
      create_action: :add_elixir,
      preset: :elixir,
      title: "Elixir package",
      edit?: false,
      target: :affected_package
    },
    "package_gleam" => %{
      resource: AffectedPackage,
      create_action: :add_gleam,
      preset: :gleam,
      title: "Gleam package",
      edit?: false,
      target: :affected_package
    },
    "channel" => %{
      resource: PackageChannel,
      title: "distribution channel",
      edit?: true,
      target: :package_channel
    },
    "event" => %{
      resource: VersionEvent,
      title: "version boundary",
      edit?: true,
      target: :version_event
    },
    "reference" => %{resource: CaseReference, title: "reference", edit?: true, target: :reference},
    "credit" => %{resource: CaseCredit, title: "credit", edit?: true, target: :credit},
    "weakness" => %{
      resource: CaseWeakness,
      title: "CWE classification",
      edit?: false,
      target: :weakness
    },
    "impact" => %{
      resource: CaseImpact,
      title: "CAPEC classification",
      edit?: true,
      target: :impact
    },
    "metric" => %{resource: CaseMetric, title: "CVSS scenario", edit?: true, target: :metric}
  }

  @impl Phoenix.LiveView
  def mount(%{"id" => id}, _session, socket) do
    socket =
      socket
      |> assign(
        # /edit and /propose act as deep links into the one workspace:
        # summary open for editing, suggest preset accordingly.
        suggest?: socket.assigns.live_action == :propose,
        editing_section: if(socket.assigns.live_action in [:view, :disclosure], do: nil, else: "summary"),
        mode: :view,
        refreshing: false,
        child_form: nil,
        credit_picker: nil,
        people_picker: nil,
        grant_form: nil,
        catalog_options: nil,
        lists_editing: false
      )
      |> CaseLifecycle.mount(id,
        load: @case_loads,
        after_fetch: fn case_record, socket -> assign_case(socket, case_record) end,
        marks_read: [:proposal_opened]
      )

    {:ok, socket}
  end

  @impl Phoenix.LiveView
  def handle_params(_params, _uri, socket) do
    {:noreply, assign_case(socket, socket.assigns.case_record)}
  end

  ## ------------------------------------------------------------ case content

  @impl Phoenix.LiveView
  def handle_event("toggle_suggest", _params, socket) do
    socket = assign(socket, suggest?: not socket.assigns.suggest?)
    {:noreply, assign_case(socket, socket.assigns.case_record)}
  end

  def handle_event("edit_section", %{"section" => section}, socket) when section in ~w(summary disclosure) do
    socket = assign(socket, editing_section: section)
    {:noreply, assign_case(socket, socket.assigns.case_record)}
  end

  def handle_event("cancel_edit", _params, socket) do
    socket = assign(socket, editing_section: nil)
    {:noreply, assign_case(socket, socket.assigns.case_record)}
  end

  def handle_event("validate", %{"form" => params}, socket) do
    {:noreply, assign(socket, content_form: AshPhoenix.Form.validate(socket.assigns.content_form, params))}
  end

  # Edit mode saves directly; propose mode diffs against the projection (the
  # case with all open proposals applied) and creates proposals from the
  # changes — untouched proposed values create nothing, changed ones become
  # counter-proposals.
  def handle_event("save", %{"form" => params} = raw, socket) do
    case put_override(params, raw) do
      {:ok, params} ->
        case socket.assigns.mode do
          :propose ->
            {:noreply, propose_content_changes(socket, params, presence(raw["reasoning"]))}

          _edit ->
            save_content(socket, params)
        end

      :error ->
        {:noreply, put_flash(socket, :error, "The CNA override must be valid JSON.")}
    end
  end

  ## -------------------------------------------------------------- derivation

  # Deriving fetches git repositories; run it off the LiveView. The case
  # notification the refresh emits reloads the page.
  def handle_event("refresh_derivation", _params, socket) do
    %{case_record: case_record, current_user: actor} = socket.assigns

    {:noreply,
     socket
     |> assign(refreshing: true)
     |> start_async(:refresh_derivation, fn ->
       Cases.refresh_case_derivation(case_record, %{refresh: true}, actor: actor)
     end)}
  end

  ## -------------------------------------------------------------- child rows

  # A proposal carries a name, so proposing keeps the plain credit form;
  # editing adds the credit by the person instead, by account or by handle.
  def handle_event("new_child", %{"type" => "credit"}, %{assigns: %{mode: :edit}} = socket) do
    {:noreply,
     assign(socket, :credit_picker, %{
       form: credit_picker_form(socket, "credit"),
       account_form: credit_picker_form(socket, "credit_account"),
       search: account_search(socket, nil)
     })}
  end

  def handle_event("new_child", %{"type" => type} = params, socket) do
    %{resource: resource, title: title} = config = Map.fetch!(@children, type)

    form =
      resource
      |> AshPhoenix.Form.for_create(Map.get(config, :create_action, :add),
        as: "child",
        actor: socket.assigns.current_user,
        params: initial_params(type, socket.assigns.display_case)
      )
      |> to_form()

    parent =
      params
      |> Map.take(["affected_package_id"])
      |> Map.put("case_id", socket.assigns.case_record.id)
      |> put_append_position(type, socket.assigns.display_case)

    # A row the actor may not add directly, such as a package with a
    # repository URL of their choice for a maintainer, is proposed instead.
    propose? =
      socket.assigns.mode == :propose or
        not Ash.can?(
          {resource, Map.get(config, :create_action, :add), %{case_id: socket.assigns.case_record.id}},
          socket.assigns.current_user
        )

    {:noreply,
     socket
     |> ensure_catalog_options(type)
     |> assign(
       child_form: %{
         form: form,
         type: type,
         title: modal_title("Add", title, propose?),
         parent: parent,
         channel_options: channel_options(type, params, socket),
         propose?: propose?
       }
     )}
  end

  # In propose mode the modal edits the *projected* row (open proposals
  # applied), so untouched proposed values don't re-propose.
  def handle_event("edit_child", %{"type" => type, "id" => id}, socket) do
    %{resource: resource, title: title} = Map.fetch!(@children, type)

    row =
      case socket.assigns.mode do
        :propose -> find_projected_row(socket.assigns.display_case, type, id)
        _edit -> Ash.get!(resource, id, actor: socket.assigns.current_user)
      end

    form =
      row
      |> AshPhoenix.Form.for_update(:edit, as: "child", actor: socket.assigns.current_user)
      |> to_form()

    propose? = socket.assigns.mode == :propose

    {:noreply,
     socket
     |> ensure_catalog_options(type)
     |> assign(
       child_form: %{
         form: form,
         type: type,
         title: modal_title("Edit", title, propose?),
         parent: %{},
         channel_options: [],
         propose?: propose?,
         repo_url_locked?: not propose? and repo_url_locked?(type, row, socket.assigns.current_user)
       }
     )}
  end

  def handle_event("validate_child", %{"child" => params}, socket) do
    %{form: form, type: type} = socket.assigns.child_form
    params = ChildParams.normalize(type, params, socket.assigns.child_form.parent)
    form = AshPhoenix.Form.validate(form, params)

    {:noreply, assign(socket, child_form: %{socket.assigns.child_form | form: form})}
  end

  def handle_event("submit_child", %{"child" => params} = raw, socket) do
    %{form: form, type: type} = socket.assigns.child_form
    params = ChildParams.normalize(type, params, socket.assigns.child_form.parent)

    if socket.assigns.child_form.propose? do
      {:noreply, propose_child_changes(socket, params, presence(raw["reasoning"]))}
    else
      case AshPhoenix.Form.submit(form, params: params) do
        {:ok, _row} ->
          {:noreply, assign(socket, child_form: nil)}

        {:error, form} ->
          {:noreply, assign(socket, child_form: %{socket.assigns.child_form | form: form})}
      end
    end
  end

  def handle_event("cancel_child", _params, socket) do
    {:noreply, assign(socket, child_form: nil)}
  end

  # The package modal's nested program-file rows.
  def handle_event("add_program_file", _params, socket) do
    {:noreply, update_child_form(socket, &AshPhoenix.Form.add_form(&1, :program_files))}
  end

  def handle_event("remove_program_file", %{"path" => path}, socket) do
    {:noreply, update_child_form(socket, &AshPhoenix.Form.remove_form(&1, path))}
  end

  # Edit mode destroys the row; propose mode files a :delete proposal.
  def handle_event("remove_child", %{"type" => type, "id" => id}, socket) do
    %{resource: resource, target: target} = Map.fetch!(@children, type)
    actor = socket.assigns.current_user

    socket =
      case socket.assigns.mode do
        :propose ->
          create_proposals(socket, [
            %{
              case_id: socket.assigns.case_record.id,
              target: target,
              operation: :delete,
              target_id: id
            }
          ])

        _edit ->
          with {:ok, row} <- Ash.get(resource, id, actor: actor),
               :ok <- Ash.destroy(row, action: :remove, actor: actor) do
            put_flash(socket, :info, "Removed.")
          else
            {:error, error} -> put_flash(socket, :error, errors_to_string(error))
          end
      end

    {:noreply, socket}
  end

  # Pushed by the .DragSort hook with the row ids in their new DOM order.
  def handle_event("reorder_references", %{"ids" => ids}, socket) do
    reorder_rows(socket, socket.assigns.case_record.references, &Cases.edit_case_reference/3, ids)
  end

  ## ----------------------------------------------------------------- credits

  def handle_event("cancel_credit_picker", _params, socket) do
    {:noreply, assign(socket, :credit_picker, nil)}
  end

  def handle_event("search_credit_account", params, socket) do
    account_params = credit_account_params(params, socket)
    picker = socket.assigns.credit_picker

    picker = %{
      picker
      | search: account_search(socket, params["query"], account_params["user_id"]),
        account_form: AshPhoenix.Form.validate(picker.account_form, account_params)
    }

    {:noreply, assign(socket, :credit_picker, picker)}
  end

  def handle_event("credit_user", params, socket) do
    picker = socket.assigns.credit_picker

    case AshPhoenix.Form.submit(picker.account_form,
           params: credit_account_params(params, socket)
         ) do
      {:ok, _credit} ->
        {:noreply, assign(socket, :credit_picker, nil)}

      {:error, form} ->
        {:noreply, assign(socket, :credit_picker, %{picker | account_form: form})}
    end
  end

  def handle_event("validate_credit", %{"credit" => params}, socket) do
    form =
      AshPhoenix.Form.validate(
        socket.assigns.credit_picker.form,
        credit_by_handle_params(params, socket)
      )

    {:noreply, assign(socket, :credit_picker, %{socket.assigns.credit_picker | form: form})}
  end

  def handle_event("credit_by_handle", %{"credit" => params}, socket) do
    case AshPhoenix.Form.submit(socket.assigns.credit_picker.form,
           params: credit_by_handle_params(params, socket)
         ) do
      {:ok, _credit} ->
        {:noreply, assign(socket, :credit_picker, nil)}

      {:error, form} ->
        {:noreply, assign(socket, :credit_picker, %{socket.assigns.credit_picker | form: form})}
    end
  end

  def handle_event("refresh_credit", %{"id" => id}, socket) do
    credit = Enum.find(socket.assigns.case_record.credits, &(&1.id == id))

    socket =
      case Cases.refresh_case_credit(credit, actor: socket.assigns.current_user) do
        {:ok, credit} -> put_flash(socket, :info, "Credit refreshed: #{credit.name}.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  ## ------------------------------------------------------------- assignments

  def handle_event("open_people_picker", _params, socket) do
    {:noreply, assign(socket, people_picker: assignee_search(socket, nil), grant_form: grant_form(socket))}
  end

  def handle_event("cancel_people_picker", _params, socket) do
    {:noreply, assign(socket, :people_picker, nil)}
  end

  def handle_event("search_assignee", params, socket) do
    {:noreply, assign(socket, :people_picker, assignee_search(socket, params["query"], params["user_id"]))}
  end

  def handle_event("assign_user", %{"user_id" => user_id} = params, socket) do
    socket =
      case Cases.assign_case_user(
             %{
               case_id: socket.assigns.case_record.id,
               user_id: user_id,
               role: params["role"] || "observer"
             },
             actor: socket.assigns.current_user
           ) do
        {:ok, _assignment} ->
          assign(socket, :people_picker, nil)

        {:error, error} ->
          put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  def handle_event("validate_grant", %{"grant" => params}, socket) do
    {:noreply, assign(socket, :grant_form, AshPhoenix.Form.validate(socket.assigns.grant_form, params))}
  end

  def handle_event("grant_by_handle", %{"grant" => params}, socket) do
    socket =
      case AshPhoenix.Form.submit(socket.assigns.grant_form, params: params) do
        {:ok, _case_record} ->
          assign(socket, :people_picker, nil)

        {:error, form} ->
          assign(socket, :grant_form, form)
      end

    {:noreply, socket}
  end

  def handle_event("withdraw_invite", %{"id" => id}, socket) do
    invite = Enum.find(socket.assigns.case_record.invites, &(&1.id == id))

    socket =
      case Cases.withdraw_case_invite(invite, actor: socket.assigns.current_user) do
        :ok -> put_flash(socket, :info, "Invite withdrawn.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  def handle_event("unassign_user", %{"id" => id}, socket) do
    assignment = Enum.find(socket.assigns.case_record.assignments, &(&1.id == id))

    socket =
      case Cases.unassign_case_user(assignment, actor: socket.assigns.current_user) do
        :ok -> put_flash(socket, :info, "User unassigned.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  def handle_event("set_assignment_role", %{"row_id" => id, "role" => role}, socket) do
    assignment = Enum.find(socket.assigns.case_record.assignments, &(&1.id == id))

    socket =
      case Cases.set_case_assignment_role(assignment, role, actor: socket.assigns.current_user) do
        {:ok, _assignment} -> socket
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  ## ------------------------------------------------------ pre-disclosure lists

  def handle_event("edit_lists", _params, socket), do: {:noreply, assign(socket, lists_editing: true)}

  def handle_event("cancel_lists", _params, socket), do: {:noreply, assign(socket, lists_editing: false)}

  def handle_event("save_lists", params, socket) do
    list_ids = params |> Map.get("list_ids", []) |> Enum.reject(&(&1 == ""))

    socket =
      case Cases.set_case_predisclosure_lists(socket.assigns.case_record, list_ids, actor: socket.assigns.current_user) do
        {:ok, _case} -> assign(socket, lists_editing: false)
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  ## --------------------------------------------------------------- proposals

  # One form per proposal with two submit buttons; the clicked button's
  # name/value pair selects the decision.
  def handle_event("resolve_proposal", %{"proposal_id" => id, "decision" => decision} = params, socket) do
    {fun, verb} =
      case decision do
        "accept" -> {&Cases.accept_case_proposal/3, "accepted"}
        "decline" -> {&Cases.decline_case_proposal/3, "declined"}
      end

    resolve_proposal(socket, id, params["resolution_note"], fun, verb)
  end

  # The button is only offered for a section whose suggestions cannot supersede
  # one another, but the pool is shared: another reviewer may resolve one
  # between the render and the click. So each is accepted on its own and the
  # flash says what actually happened rather than assuming all of them landed.
  def handle_event("accept_section_proposals", %{"section" => section_id}, socket) do
    actor = socket.assigns.current_user

    {accepted, failed} =
      socket.assigns.case_record
      |> section_suggestions(section_id)
      |> Enum.split_with(fn proposal ->
        match?({:ok, _proposal}, Cases.accept_case_proposal(proposal, %{}, actor: actor))
      end)

    {:noreply, put_flash_for_bulk_accept(socket, length(accepted), length(failed))}
  end

  def handle_event("withdraw_proposal", %{"id" => id}, socket) do
    proposal = Enum.find(socket.assigns.case_record.proposals, &(&1.id == id))

    socket =
      case Cases.withdraw_case_proposal(proposal, actor: socket.assigns.current_user) do
        {:ok, _proposal} -> put_flash(socket, :info, "Proposal withdrawn.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  @impl Phoenix.LiveView
  def handle_async(:refresh_derivation, {:ok, {:ok, _case_record}}, socket) do
    {:noreply, assign(socket, refreshing: false)}
  end

  def handle_async(:refresh_derivation, {:ok, {:error, error}}, socket) do
    {:noreply,
     socket
     |> assign(refreshing: false)
     |> put_flash(:error, "Deriving failed: #{errors_to_string(error)}")}
  end

  def handle_async(:refresh_derivation, {:exit, _reason}, socket) do
    {:noreply,
     socket
     |> assign(refreshing: false)
     |> put_flash(:error, unexpected_error())}
  end

  ## ----------------------------------------------------------------- helpers

  # A save without the CNA-override textarea must not touch (and thereby
  # clear) the override.
  defp put_override(params, %{"cna_override_json" => json}) do
    case decode_override(json) do
      {:ok, override} -> {:ok, Map.put(params, "cna_override", override)}
      :error -> :error
    end
  end

  defp put_override(params, _raw), do: {:ok, params}

  defp save_content(socket, params) do
    case AshPhoenix.Form.submit(socket.assigns.content_form, params: params) do
      {:ok, _case_record} ->
        {:noreply, assign(socket, editing_section: nil, content_form: nil)}

      {:error, form} ->
        {:noreply, assign(socket, content_form: form)}
    end
  end

  defp put_flash_for_bulk_accept(socket, 0, _failed) do
    put_flash(
      socket,
      :error,
      "Nothing was accepted — the suggestions have already been resolved."
    )
  end

  defp put_flash_for_bulk_accept(socket, accepted, 0) do
    put_flash(socket, :info, "Accepted #{suggestion_count(accepted)}.")
  end

  defp put_flash_for_bulk_accept(socket, accepted, failed) do
    put_flash(
      socket,
      :info,
      "Accepted #{suggestion_count(accepted)}; #{failed} could not be and stayed open."
    )
  end

  defp suggestion_count(1), do: "1 suggestion"
  defp suggestion_count(count), do: "#{count} suggestions"

  defp resolve_proposal(socket, id, note, fun, verb) do
    proposal = Enum.find(socket.assigns.case_record.proposals, &(&1.id == id))
    args = %{resolution_note: presence(note)}

    socket =
      case fun.(proposal, args, actor: socket.assigns.current_user) do
        {:ok, _proposal} -> put_flash(socket, :info, "Proposal #{verb}.")
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  defp assign_case(socket, case_record) do
    actor = socket.assigns.current_user
    # The Disclosure tab has no suggest toggle: whoever may edit edits directly.
    suggest? = socket.assigns.suggest? and socket.assigns.live_action != :disclosure
    mode = derive_mode(case_record, actor, suggest?)

    # Propose mode works against the projection: the case with every open
    # proposal applied as if accepted.
    projection = if mode == :propose, do: Projection.project(case_record)
    display_case = if projection, do: projection.case, else: case_record

    content_form =
      if mode in [:edit, :propose] and socket.assigns.editing_section in ~w(summary disclosure) do
        display_case
        |> AshPhoenix.Form.for_update(:edit, as: "form", actor: actor)
        |> to_form()
      end

    assign(socket,
      case_record: case_record,
      display_case: display_case,
      projection: projection,
      mode: mode,
      content_form: content_form,
      can_refresh: Cases.can_refresh_case_derivation?(actor, case_record, validate?: true),
      lists: lists(socket.assigns.live_action, case_record, actor),
      page_title: case_record.title || "Case"
    )
  end

  # The lists the case is on, for whoever may see them; nil for anyone else.
  # The case's lists, the manual lists a POC may choose and every selector
  # list whose patterns match one of the case's packages, with what holds the
  # case back. Nil off the Disclosure tab and for anyone who may not see lists.
  defp lists(:disclosure, case_record, actor) do
    if Ash.can?({case_record, :set_predisclosure_lists}, actor) do
      all = Predisclosure.list_predisclosure_lists!(actor: actor)

      loaded =
        Ash.load!(case_record, [:predisclosure_lists, affected_packages: [channels: [:purl]]], actor: actor)

      on_case = MapSet.new(loaded.predisclosure_lists, & &1.id)
      facts = Selector.facts(loaded)
      now = DateTime.utc_now()

      selector_rows =
        for %{kind: :selector} = list <- all,
            explanation = Selector.explain(list, facts, now),
            explanation.matches != [],
            do: %{
              list: list,
              explanation: explanation,
              on_case?: MapSet.member?(on_case, list.id)
            }

      %{
        on_case: loaded.predisclosure_lists,
        manual: Enum.filter(all, &(&1.kind == :manual)),
        tlp_label: facts.tlp_label,
        selector_rows: selector_rows
      }
    end
  end

  defp lists(_live_action, _case_record, _actor), do: nil

  # Intent is a property of the save, not the page: who you are and the case
  # state decide whether edits apply directly or become suggestions. The
  # suggest toggle only matters while direct editing is possible; on frozen
  # cases suggesting is all there is.
  defp derive_mode(case_record, actor, suggest?) do
    cond do
      can_edit?(case_record, actor) and not suggest? -> :edit
      can_propose?(case_record, actor) -> :propose
      can_edit?(case_record, actor) -> :edit
      true -> :view
    end
  end

  defp suggest_forced?(case_record, actor) do
    not can_edit?(case_record, actor) and can_propose?(case_record, actor)
  end

  ## ------------------------------------------------------ proposal building

  # Content saved in propose mode: `Build` diffs the params against the
  # projection; this only supplies the assigns it needs and files the result.
  defp propose_content_changes(socket, params, reasoning) do
    %{display_case: display_case, projection: projection, case_record: case_record} =
      socket.assigns

    proposals =
      Build.content_proposals(case_record.id, display_case, projection, params, reasoning)

    create_proposals(socket, proposals)
  end

  # "Propose" in the child modal: an :insert proposal for an add form, one
  # :set proposal per changed field for an edit form.
  defp propose_child_changes(socket, params, reasoning) do
    %{form: form, type: type} = socket.assigns.child_form
    config = Map.fetch!(@children, type)
    case_id = socket.assigns.case_record.id

    # Leaving the form machinery: nested program-file rows become the stored
    # list shape, both for payloads and for the changed-field diff below.
    params =
      case params do
        %{"program_files" => %{} = files} ->
          Map.put(params, "program_files", ChildParams.program_files_list(files))

        params ->
          params
      end

    proposals =
      case form.source.type do
        :create ->
          Build.insert_proposals(config, case_id, params, reasoning)

        :update ->
          Build.set_proposals(
            config,
            case_id,
            form.source.data,
            socket.assigns.projection,
            params,
            reasoning
          )
      end

    socket = assign(socket, child_form: nil)
    create_proposals(socket, proposals)
  end

  defp create_proposals(socket, []), do: put_flash(socket, :info, "No changes to propose.")

  defp create_proposals(socket, proposals) do
    actor = socket.assigns.current_user

    result =
      Enum.reduce_while(proposals, 0, fn attrs, count ->
        case Cases.create_case_proposal(attrs, actor: actor) do
          {:ok, _proposal} -> {:cont, count + 1}
          {:error, error} -> {:halt, {:error, error, count}}
        end
      end)

    case result do
      {:error, error, count} ->
        put_flash(
          socket,
          :error,
          "Created #{count} proposal(s), then failed: #{errors_to_string(error)}"
        )

      count ->
        put_flash(socket, :info, "Created #{count} proposal(s).")
    end
  end

  defp decode_override(nil), do: {:ok, nil}

  defp decode_override(json) do
    case String.trim(json) do
      "" ->
        {:ok, nil}

      trimmed ->
        case JSON.decode(trimmed) do
          {:ok, override} when is_map(override) -> {:ok, override}
          _other -> :error
        end
    end
  end

  defp presence(nil), do: nil

  defp presence(value) when is_binary(value), do: if(String.trim(value) == "", do: nil, else: value)

  defp can_edit?(case_record, user), do: Cases.can_edit_case?(user, case_record, %{}, validate?: true)

  # Writing on a case asks two separate questions, and only the first is about
  # the row being written. Whether this is your case to work on is what reading
  # it already answers — POC, or assigned — and asking the child action instead
  # would not work: its policy reaches the case through a row that does not
  # exist yet, so the check comes back `:unknown` until the insert runs.
  defp can_comment?(case_record, user), do: Ash.can?({case_record, :read}, user)

  # Whether the case is still open to proposals is the second question. Asking
  # the action would mean inventing a whole proposal to ask about, since its
  # target validation runs first and rejects a shapeless one — so the state
  # itself is read, mirroring `Proposal.Validations.CaseState`.
  defp can_propose?(case_record, user),
    do: can_comment?(case_record, user) and case_record.state not in [:closed, :merged]

  defp marks(nil), do: %{phantom: MapSet.new(), deleted: MapSet.new()}
  defp marks(projection), do: %{phantom: projection.phantom_ids, deleted: projection.deleted_ids}

  @doc "DaisyUI badge class for a case state."
  def state_badge_class(:submitted), do: "badge-warning"
  def state_badge_class(:triage), do: "badge-info"
  def state_badge_class(:merged), do: "badge-neutral"
  def state_badge_class(:draft), do: "badge-warning"
  def state_badge_class(:review), do: "badge-info"
  def state_badge_class(:approved), do: "badge-accent"
  def state_badge_class(:publishing), do: "badge-info"
  def state_badge_class(:published), do: "badge-success"
  def state_badge_class(:closed), do: "badge-neutral"
  def state_badge_class(_other), do: "badge-ghost"

  defp pretty_json(nil), do: ""
  # Jason, not the stdlib JSON module: only Jason has a pretty printer.
  defp pretty_json(value), do: Jason.encode!(value, pretty: true)

  defp enum_options(enum), do: Enum.map(enum.values(), &{&1 |> to_string() |> String.replace("_", " "), &1})

  # The value a :set suggestion would replace, read from the raw (unprojected)
  # case so the diff shows what acceptance actually changes. Only open
  # proposals diff against the live case — once resolved, the current value
  # no longer reflects what the suggestion was made against.
  defp proposal_old_value(case_record, %{operation: :set, state: :open} = proposal) do
    target = proposal_target_row(case_record, proposal)
    field = String.to_existing_atom(proposal.field_name)
    if target, do: Map.get(target, field)
  rescue
    ArgumentError -> nil
  end

  defp proposal_old_value(_case_record, _proposal), do: nil

  defp proposal_tlp(case_record, %{operation: :set, target: :case, field_name: "tlp"} = proposal) do
    case Ash.Type.cast_input(Tlp, proposal.proposed_value["value"], []) do
      {:ok, %Tlp{} = new} -> {proposal_old_value(case_record, proposal), new}
      _uncastable -> nil
    end
  end

  defp proposal_tlp(_case_record, _proposal), do: nil

  defp proposal_target_row(case_record, %{target: :case}), do: case_record

  defp proposal_target_row(case_record, proposal) do
    rows =
      case proposal.target do
        :affected_package -> case_record.affected_packages
        :package_channel -> Enum.flat_map(case_record.affected_packages, & &1.channels)
        :version_event -> Enum.flat_map(case_record.affected_packages, & &1.version_events)
        :reference -> case_record.references
        :credit -> case_record.credits
        :weakness -> case_record.weaknesses
        :impact -> case_record.impacts
        :metric -> case_record.metrics
      end

    Enum.find(rows, &(&1.id == proposal.target_id))
  end

  defp format_proposal_value(nil), do: nil
  defp format_proposal_value(value) when is_binary(value), do: value
  defp format_proposal_value(%CVSS{vector: vector}), do: vector

  defp format_proposal_value(value) when is_list(value) do
    Enum.map_join(value, "\n", &format_proposal_value/1)
  end

  defp format_proposal_value(value) when is_atom(value), do: to_string(value)

  defp format_proposal_value(%module{} = value) when module in [DateTime, NaiveDateTime, Date, Time],
    do: module.to_iso8601(value)

  defp format_proposal_value(%_{} = struct) do
    struct |> Map.from_struct() |> Map.delete(:__meta__) |> pretty_json()
  end

  defp format_proposal_value(value), do: pretty_json(value)

  # `Phoenix.HTML.Form.normalize_value/2` drops the seconds of a
  # datetime-local value, so a save of any other field would truncate them.
  defp datetime_local_value(%DateTime{} = value),
    do: value |> DateTime.to_naive() |> NaiveDateTime.truncate(:second) |> NaiveDateTime.to_iso8601()

  defp datetime_local_value(value), do: value

  # The stored date stays valid even once it has passed, so the browser's
  # range check does not block saving the rest of the form.
  defp planned_disclosure_min(nil), do: datetime_local_value(DateTime.utc_now())

  defp planned_disclosure_min(%DateTime{} = stored),
    do: [stored, DateTime.utc_now()] |> Enum.min(DateTime) |> datetime_local_value()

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
        active={if @live_action == :disclosure, do: :disclosure, else: :workspace}
      >
        <:actions>
          <CaseLifecycle.lifecycle_actions case_record={@case_record} current_user={@current_user} />
        </:actions>
      </.case_header>

      <.page_container :if={@live_action == :disclosure} class="space-y-4">
        <div id="disclosure">
          <.disclosure_section
            case_record={@display_case}
            raw_case_record={@case_record}
            content_form={@editing_section == "disclosure" && @content_form}
            mode={@mode}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          />
        </div>
        <.lists_panel :if={@lists} lists={@lists} editing={@lists_editing} />
        <.selector_panel :if={@lists} lists={@lists} />
      </.page_container>

      <.page_container :if={@live_action != :disclosure} width={:wide}>
        <:left width={:narrow} class="lg:sticky lg:top-24">
          <.suggest_toggle
            :if={@mode != :view and can_propose?(@case_record, @current_user)}
            id="suggest-toggle"
            on?={@mode == :propose}
            forced?={suggest_forced?(@case_record, @current_user)}
            class="mb-4"
          />
          <.section_nav sections={workspace_sections(@display_case, @case_record.proposals)} />
        </:left>

        <div class="space-y-8 min-w-0">
          <.suggest_toggle
            :if={@mode != :view and can_propose?(@case_record, @current_user)}
            id="suggest-toggle-mobile"
            on?={@mode == :propose}
            forced?={suggest_forced?(@case_record, @current_user)}
            class="lg:hidden"
          />
          <div id="summary">
            <.content_section
              case_record={@display_case}
              raw_case_record={@case_record}
              content_form={@editing_section == "summary" && @content_form}
              mode={@mode}
              current_user={@current_user}
              can_resolve={can_edit?(@case_record, @current_user)}
            />
          </div>
          <.rows_section
            id="severity"
            heading="Severity"
            type="metric"
            add_label="Add scenario"
            rows={@display_case.metrics}
            mode={@mode}
            marks={marks(@projection)}
            bullet?={false}
            raw_case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          >
            <:row :let={metric}>
              <.metric_summary
                row_id={"metric-#{metric.id}"}
                scenario={metric.scenario}
                vector={metric.cvss_v4 && metric.cvss_v4.vector}
                score={metric.cvss_v4 && metric.cvss_v4.score}
              />
            </:row>
          </.rows_section>
          <div id="affected">
            <.affected_section
              case_record={@display_case}
              raw_case_record={@case_record}
              mode={@mode}
              marks={marks(@projection)}
              current_user={@current_user}
              can_resolve={can_edit?(@case_record, @current_user)}
              can_refresh={@can_refresh}
              refreshing={@refreshing}
            />
          </div>
          <.rows_section
            id="references"
            heading="References"
            type="reference"
            add_label="Add reference"
            rows={@display_case.references}
            mode={@mode}
            marks={marks(@projection)}
            sort_event="reorder_references"
            raw_case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
            has_footer?={@display_case.derived_references != []}
          >
            <:row :let={reference}>
              <span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1 text-sm">
                <CveView.reference
                  url={reference.url}
                  tags={reference.tags}
                  name={reference.name}
                  pills={:all}
                />
              </span>
            </:row>
            <:footer>
              <.derived_references refs={@display_case.derived_references} />
            </:footer>
          </.rows_section>
          <.rows_section
            id="credits"
            heading="Credits"
            type="credit"
            add_label="Add credit"
            rows={@display_case.credits}
            mode={@mode}
            marks={marks(@projection)}
            bullet?={false}
            raw_case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          >
            <:row :let={credit}>
              <span class="inline-flex flex-wrap items-center gap-x-1.5 gap-y-1">
                <.avatar_disc :if={credit_user(credit)} user={credit_user(credit)} />
                <span>{credit.name}{if credit.organization, do: " / #{credit.organization}"}</span>
                <span
                  :for={type <- credit.credit_types}
                  class="badge badge-ghost badge-xs"
                >
                  {CaseCredit.CreditType.render(type)}
                </span>
                <.mono_chip :for={handle <- credit.handles} size={:small}>
                  {handle.strategy}/{handle.username}
                </.mono_chip>
                <button
                  :if={
                    @mode == :edit and (credit.user_id != nil or credit.handles != []) and
                      Cases.can_refresh_case_credit?(@current_user, credit)
                  }
                  type="button"
                  class="btn btn-ghost btn-xs px-1"
                  title="Copy the name from the account or the provider profile again"
                  phx-click="refresh_credit"
                  phx-value-id={credit.id}
                >
                  <.icon name="hero-arrow-path" class="size-3.5" />
                </button>
              </span>
            </:row>
          </.rows_section>
          <.rows_section
            id="weaknesses"
            heading="Weaknesses (CWE)"
            type="weakness"
            add_label="Add CWE"
            rows={@display_case.weaknesses}
            mode={@mode}
            marks={marks(@projection)}
            raw_case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          >
            <:row :let={weakness}>
              <.link
                href={"https://cwe.mitre.org/data/definitions/#{weakness.cwe_id}.html"}
                target="_blank"
                rel="noopener noreferrer"
                class="link font-mono"
              >
                CWE-{weakness.cwe_id}
              </.link>
              {weakness.weakness.name}
            </:row>
          </.rows_section>
          <.rows_section
            id="impacts"
            heading="Impacts (CAPEC)"
            type="impact"
            add_label="Add CAPEC"
            rows={@display_case.impacts}
            mode={@mode}
            marks={marks(@projection)}
            raw_case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          >
            <:row :let={impact}>
              <.link
                href={"https://capec.mitre.org/data/definitions/#{impact.capec_id}.html"}
                target="_blank"
                rel="noopener noreferrer"
                class="link font-mono"
              >
                CAPEC-{impact.capec_id}
              </.link>
              {impact.attack_pattern.name}
              <.markdown
                :if={impact.description_md}
                content={impact.description_md}
                class="mt-1 text-sm text-base-content/80"
              />
            </:row>
          </.rows_section>

          <.resolved_suggestions_disclosure
            :if={resolved_proposals(@case_record) != []}
            case_record={@case_record}
            current_user={@current_user}
            can_resolve={can_edit?(@case_record, @current_user)}
          />
        </div>

        <:right width={:wide} class="space-y-4">
          <.panel id="recent-comments">
            <:title>Comments</:title>
            <:actions :if={@case_record.comment_count > 0}>
              <.link navigate={~p"/cases/#{@case_record.id}/comments"} class="link link-hover">
                All {@case_record.comment_count}
              </.link>
            </:actions>
            <div :if={recent_comments(@case_record) != []} class="space-y-2">
              <.comment_card
                :for={comment <- recent_comments(@case_record)}
                row_id={"rail-comment-#{comment.id}"}
                comment={comment}
                viewer_id={@current_user.id}
                can_react={can_comment?(@case_record, @current_user)}
                collapsible
                attachments_href={~p"/cases/#{@case_record.id}/comments#comment-#{comment.id}"}
              />
            </div>
            <p :if={recent_comments(@case_record) == []} class="text-sm text-base-content/60">
              No comments yet.
            </p>
          </.panel>
          <.panel id="suggestions">
            <:title>Suggestions</:title>
            <ul :if={open_proposals(@case_record) != []} class="space-y-1.5 text-sm">
              <li :for={proposal <- open_proposals(@case_record)} class="flex items-center gap-2">
                <span class="text-info font-bold shrink-0">◆</span>
                <span class="truncate text-base-content/80">
                  {proposal_field_ref(proposal)}
                  <span class="text-base-content/50">— <.user_name user={proposal.author} /></span>
                </span>
                <.link
                  href={suggestion_href(@case_record, proposal)}
                  class="link link-hover text-primary text-xs ml-auto shrink-0"
                >
                  Jump
                </.link>
              </li>
            </ul>
            <p :if={open_proposals(@case_record) == []} class="text-sm text-base-content/60">
              No open suggestions.
            </p>
          </.panel>
          <.panel>
            <:title>Activity</:title>
            <:actions>
              <.link navigate={~p"/cases/#{@case_record.id}/comments"} class="link link-hover">
                Comments
              </.link>
            </:actions>
            <.activity_feed entries={activity_entries(@case_record)} />
          </.panel>
          <.assignments_section case_record={@case_record} current_user={@current_user} />
        </:right>

        <.child_modal
          :if={@child_form}
          child_form={@child_form}
          catalog_options={@catalog_options}
          mode={@mode}
        />
      </.page_container>

      <.people_picker_modal
        :if={@people_picker}
        search={@people_picker}
        grant_form={@grant_form}
        can_assign={Cases.can_assign_case_user?(@current_user, %{case_id: @case_record.id})}
      />

      <.credit_picker_modal
        :if={@credit_picker}
        search={@credit_picker.search}
        account_form={@credit_picker.account_form}
        credit_form={@credit_picker.form}
      />

      <CaseLifecycle.lifecycle_modal
        case_record={@case_record}
        current_user={@current_user}
        modal={@lifecycle_modal}
      />
    </Layouts.app>
    """
  end

  # The rail's per-section markers: readiness (heuristic) plus open-suggestion
  # counts mapped onto the section a proposal targets.
  defp workspace_sections(display_case, proposals) do
    open = Enum.filter(proposals, &(&1.state == :open))
    counts = Enum.frequencies_by(open, &section_for_proposal/1)

    sections =
      display_case
      |> Readiness.sections()
      |> Enum.map(&Map.put(&1, :suggestions, Map.get(counts, &1.id, 0)))

    sections ++
      [%{id: "suggestions", label: "Suggestions", status: nil, suggestions: length(open)}]
  end

  defp section_for_proposal(%{target: target}) when target in [:affected_package, :package_channel, :version_event],
    do: "affected"

  defp section_for_proposal(%{target: :metric}), do: "severity"
  defp section_for_proposal(%{target: :reference}), do: "references"
  defp section_for_proposal(%{target: :credit}), do: "credits"
  defp section_for_proposal(%{target: :weakness}), do: "weaknesses"
  defp section_for_proposal(%{target: :impact}), do: "impacts"

  defp section_for_proposal(%{target: :case, field_name: field}) when field in ~w(tlp planned_disclosure_at),
    do: "disclosure"

  defp section_for_proposal(_case_field), do: "summary"

  defp disclosure_passed?(%{planned_disclosure_at: %DateTime{} = at, published_at: nil, state: state})
       when state not in [:closed, :merged], do: DateTime.before?(at, DateTime.utc_now())

  defp disclosure_passed?(_case_record), do: false

  # Disclosure suggestions render on the Disclosure tab.
  defp suggestion_href(case_record, proposal) do
    case section_for_proposal(proposal) do
      "disclosure" -> ~p"/cases/#{case_record.id}/disclosure" <> "#suggestion-#{proposal.id}"
      _section -> "#suggestion-#{proposal.id}"
    end
  end

  defp open_proposals(case_record) do
    Enum.filter(case_record.proposals, &(&1.state == :open))
  end

  # Open suggestions targeting one workspace section, oldest first — rendered
  # inline inside that section's own card rather than a separate aggregate.
  defp section_suggestions(case_record, section_id) do
    case_record
    |> open_proposals()
    |> Enum.filter(&(section_for_proposal(&1) == section_id))
    |> Enum.sort_by(& &1.inserted_at, DateTime)
  end

  defp recent_comments(case_record) do
    case_record.comments
    |> Enum.sort_by(& &1.inserted_at, {:desc, DateTime})
    |> Enum.take(5)
  end

  defp comments_by_proposal(case_record) do
    Enum.group_by(case_record.comments, & &1.proposal_id)
  end

  defp resolved_proposals(case_record) do
    case_record.proposals
    |> Enum.reject(&(&1.state == :open))
    |> Enum.sort_by(& &1.resolved_at, {:desc, DateTime})
  end

  # Comments and suggestion events interleaved, newest first.
  defp activity_entries(case_record) do
    comments = comment_entries(case_record)

    proposals =
      Enum.map(case_record.proposals, fn proposal ->
        %{
          kind: :proposal,
          who: proposal.author,
          at: proposal.inserted_at,
          body: "suggested a change to",
          chip: proposal_field_ref(proposal),
          suffix: if(proposal.state != :open, do: " (#{proposal.state})")
        }
      end)

    (comments ++ proposals)
    |> Enum.sort_by(& &1.at, {:desc, DateTime})
    |> Enum.take(25)
  end

  # The rail says a comment happened and links to the Comments tab, which is
  # where one is read. A run by the same author counts as one line, so a long
  # exchange does not crowd out the suggestions beside it.
  defp comment_entries(case_record) do
    case_record.comments
    |> Enum.sort_by(& &1.inserted_at, {:desc, DateTime})
    |> Enum.chunk_by(&author_key/1)
    |> Enum.map(fn [newest | _rest] = run ->
      %{
        kind: :comment,
        who: newest.author,
        who_label: github_author_label(newest),
        who_suffix: github_author_suffix(newest),
        at: newest.inserted_at,
        body: comment_run_label(length(run)),
        navigate: ~p"/cases/#{case_record.id}/comments"
      }
    end)
  end

  defp comment_run_label(1), do: "wrote a comment"
  defp comment_run_label(count), do: "wrote #{count} comments"

  # A comment read from GitHub names an account only when one holds the login,
  # so an unclaimed one is grouped by the login GitHub named. Two logins are
  # two runs.
  defp author_key(%{author: %{id: id}}), do: id
  defp author_key(%{source: :github, github_author_login: login}), do: {:github, login}
  defp author_key(%{author: nil}), do: :deleted

  # An account that wrote on GitHub keeps its name, so where it was written
  # follows the name instead of replacing it.
  defp github_author_label(%{source: :github, author: %{}}), do: nil

  defp github_author_label(%{source: :github, github_author_login: login}) when is_binary(login),
    do: "@" <> login <> " (GitHub)"

  defp github_author_label(%{source: :github}), do: "A GitHub user"
  defp github_author_label(_comment), do: nil

  defp github_author_suffix(%{source: :github, author: %{}, github_author_login: login}) when is_binary(login),
    do: "as @" <> login <> " on GitHub"

  defp github_author_suffix(%{source: :github, author: %{}}), do: "on GitHub"
  defp github_author_suffix(_comment), do: nil

  defp proposal_field_ref(%{operation: :set, target: :case, field_name: field}), do: "case.#{field}"

  defp proposal_field_ref(%{operation: :set, target: target, field_name: field}), do: "#{target}.#{field}"

  defp proposal_field_ref(%{target: target}), do: to_string(target)

  # Renders every open suggestion targeting one section, inline inside that
  # section's own card (for Affected: once at section level, below the
  # per-package cards — a package :insert proposal has no card of its own) —
  # the aggregate "Suggestions" section is gone; this is its only rendering
  # now, plus the rail's compact queue and the bottom "Resolved suggestions"
  # disclosure.
  attr :case_record, :map, required: true
  attr :section_id, :string, required: true
  attr :current_user, :map, required: true
  attr :can_resolve, :boolean, required: true

  defp inline_suggestions(assigns) do
    suggestions = section_suggestions(assigns.case_record, assigns.section_id)

    assigns =
      assign(assigns,
        suggestions: suggestions,
        comments: comments_by_proposal(assigns.case_record),
        accept_all_blocker: accept_all_blocker(suggestions)
      )

    ~H"""
    <div
      :if={@can_resolve and length(@suggestions) > 1}
      class="mt-3 flex items-center justify-end gap-2"
    >
      <span :if={@accept_all_blocker} class="text-xs text-base-content/60">
        {@accept_all_blocker}
      </span>
      <button
        class="btn btn-xs btn-primary"
        disabled={@accept_all_blocker != nil}
        phx-click="accept_section_proposals"
        phx-value-section={@section_id}
      >
        Accept all {length(@suggestions)}
      </button>
    </div>

    <div :for={proposal <- @suggestions} class="mt-3">
      <.suggestion_card
        id={"suggestion-#{proposal.id}"}
        proposal={proposal}
        old={format_proposal_value(proposal_old_value(@case_record, proposal))}
        new={format_proposal_value(proposal.proposed_value["value"])}
        tlp={proposal_tlp(@case_record, proposal)}
        can_resolve={@can_resolve}
        own={proposal.author_id == @current_user.id}
        comments={Map.get(@comments, proposal.id, [])}
      >
        <.proposal_payload
          proposal={proposal}
          removing={proposal_target_row(@case_record, proposal)}
          class="mt-1 max-h-96"
        />
      </.suggestion_card>
    </div>
    """
  end

  # Why a section cannot be accepted in one go, or nil when it can.
  #
  # Accepting a proposal supersedes the ones it competes with (see
  # `Varsel.Cases.Proposal.Changes.SupersedeCompeting`), so for those the
  # outcome depends on which is accepted first — a choice a single button
  # cannot make on the reviewer's behalf. The keys below are that change's own:
  # a :delete claims its whole row, two :sets collide on the same field.
  defp accept_all_blocker(proposals) do
    cond do
      Enum.any?(proposals, &(&1.operation == :delete)) ->
        "A removal here would settle the rest — accept them one at a time."

      competing_sets?(proposals) ->
        "Two suggestions change the same field — pick between them first."

      true ->
        nil
    end
  end

  defp competing_sets?(proposals) do
    keys =
      for %{operation: :set} = proposal <- proposals,
          do: {proposal.target, proposal.target_id, proposal.field_name}

    length(Enum.uniq(keys)) < length(keys)
  end

  defp content_section(assigns) do
    ~H"""
    <.edit_mode_notice :if={@content_form} mode={@mode} />
    <.panel editing?={!!@content_form}>
      <:title>{if @content_form, do: "Summary — editing", else: "Summary"}</:title>
      <:actions>
        <button
          :if={@mode != :view and !@content_form}
          class="link link-hover text-primary"
          phx-click="edit_section"
          phx-value-section="summary"
        >
          Edit
        </button>
      </:actions>
      <.form
        :if={@content_form}
        for={@content_form}
        id="case-content-form"
        phx-change="validate"
        phx-submit="save"
      >
        <.input field={@content_form[:title]} type="text">
          <:label>Title</:label>
        </.input>
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-description-md"
          field={@content_form[:description_md]}
          label="Description"
          rows={8}
        />
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-workarounds-md"
          field={@content_form[:workarounds_md]}
          label="Workarounds (optional)"
          rows={3}
        />
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-configurations-md"
          field={@content_form[:configurations_md]}
          label="Configurations (optional)"
          rows={3}
        />
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-solutions-md"
          field={@content_form[:solutions_md]}
          label="Solutions (optional)"
          rows={3}
        />
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-technical-analysis-md"
          field={@content_form[:technical_analysis_md]}
          label="Technical analysis (optional)"
          rows={6}
        />
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-proof-of-concept-md"
          field={@content_form[:proof_of_concept_md]}
          label="Proof of concept (optional)"
          rows={6}
        />
        <.input
          field={@content_form[:discovery]}
          type="select"
          options={enum_options(Varsel.Cases.Case.Discovery)}
        >
          <:label>Discovery</:label>
        </.input>
        <.input
          field={@content_form[:date_public]}
          type="datetime-local"
          step="1"
          value={datetime_local_value(@content_form[:date_public].value)}
        >
          <:label>Publicly disclosed (UTC, optional)</:label>
        </.input>
        <.live_component
          module={VarselWeb.MarkdownInput}
          id="case-internal-notes"
          field={@content_form[:internal_notes]}
          label="Internal notes (never published)"
          rows={3}
        />

        <.disclosure id="cna-override-disclosure" title="Advanced: CNA override" class="mt-2">
          <label class="label mt-2 text-sm">
            RFC 7396 JSON Merge Patch applied to the rendered CNA container
          </label>
          <textarea name="cna_override_json" rows="4" class="w-full textarea font-mono text-sm">{pretty_json(@case_record.cna_override)}</textarea>
        </.disclosure>

        <.edit_actions mode={@mode} cancel="cancel_edit" />
      </.form>

      <.case_content
        :if={!@content_form}
        description={@case_record.description_md}
        date_public={@case_record.date_public}
        affected_summary={@case_record.affected_summary}
        configurations={@case_record.configurations_md}
        workarounds={@case_record.workarounds_md}
        solutions={@case_record.solutions_md}
        technical_analysis={@case_record.technical_analysis_md}
        proof_of_concept={@case_record.proof_of_concept_md}
        internal_notes={@case_record.internal_notes}
      />

      <.inline_suggestions
        case_record={@raw_case_record}
        section_id="summary"
        current_user={@current_user}
        can_resolve={@can_resolve}
      />
    </.panel>
    """
  end

  defp disclosure_section(assigns) do
    ~H"""
    <.edit_mode_notice :if={@content_form} mode={@mode} />
    <.panel editing?={!!@content_form}>
      <:title>{if @content_form, do: "Disclosure — editing", else: "Disclosure"}</:title>
      <:actions>
        <button
          :if={@mode != :view and !@content_form}
          class="link link-hover text-primary"
          phx-click="edit_section"
          phx-value-section="disclosure"
        >
          Edit
        </button>
      </:actions>
      <.form
        :if={@content_form}
        for={@content_form}
        id="case-disclosure-form"
        phx-change="validate"
        phx-submit="save"
      >
        <.tlp_input field={@content_form[:tlp]} />
        <.input
          field={@content_form[:planned_disclosure_at]}
          type="datetime-local"
          step="1"
          min={planned_disclosure_min(@case_record.planned_disclosure_at)}
          value={datetime_local_value(@content_form[:planned_disclosure_at].value)}
        >
          <:label>Planned disclosure (UTC, optional)</:label>
        </.input>
        <.edit_actions mode={@mode} cancel="cancel_edit" />
      </.form>

      <div :if={!@content_form} id="case-disclosure">
        <div class="flex items-start gap-3">
          <.tlp_chip label={@case_record.tlp.label} caveat={@case_record.tlp.caveat} class="shrink-0" />
          <p class="text-sm text-base-content/80">{Label.description(@case_record.tlp.label)}</p>
        </div>
        <div :if={@case_record.tlp.caveat} id="case-tlp-caveat" class="mt-2 text-sm">
          <span class="font-semibold text-base-content/70">Caveat:</span>
          <span class="whitespace-pre-wrap break-words">{@case_record.tlp.caveat}</span>
        </div>
        <div id="case-planned-disclosure" class="mt-3 flex flex-wrap items-center gap-2 text-sm">
          <span class="font-semibold text-base-content/70">Planned disclosure:</span>
          <%= if @case_record.planned_disclosure_at do %>
            <time datetime={DateTime.to_iso8601(@case_record.planned_disclosure_at)}>
              {Calendar.strftime(@case_record.planned_disclosure_at, "%Y-%m-%d %H:%M UTC")}
            </time>
            <span :if={disclosure_passed?(@case_record)} class="badge badge-warning badge-sm">
              passed
            </span>
          <% else %>
            <span class="text-base-content/60">not set</span>
          <% end %>
        </div>
      </div>

      <.inline_suggestions
        case_record={@raw_case_record}
        section_id="disclosure"
        current_user={@current_user}
        can_resolve={@can_resolve}
      />
    </.panel>
    """
  end

  attr :lists, :map, required: true
  attr :editing, :boolean, required: true

  defp lists_panel(assigns) do
    ~H"""
    <.panel>
      <:title>Pre-disclosure lists</:title>
      <:actions>
        <button
          :if={!@editing}
          id="edit-lists"
          class="link link-hover text-primary"
          phx-click="edit_lists"
        >
          Change manual lists
        </button>
      </:actions>

      <div id="case-lists" class="flex flex-wrap items-center gap-2 text-sm">
        <span
          :for={list <- @lists.on_case}
          id={"case-list-#{list.id}"}
          class="badge badge-outline badge-sm"
          title={if list.kind == :selector, do: "Joined through the list's selectors"}
        >
          {list.name}
          <span :if={list.kind == :selector} class="text-base-content/60">· selector</span>
        </span>
        <span :if={@lists.on_case == []} class="text-base-content/60">Not on any list.</span>
      </div>

      <form
        :if={@editing}
        id="case-lists-form"
        phx-submit="save_lists"
        class="mt-3 space-y-2 rounded-lg border border-base-300 bg-base-200 p-3 text-sm"
      >
        <%!-- Sentinel so unchecking every box still submits the field. --%>
        <input type="hidden" name="list_ids[]" value="" />
        <p :if={@lists.manual == []} class="text-base-content/60">
          No manual lists exist yet. Create them on the Lists page.
        </p>
        <label :for={list <- @lists.manual} class="flex cursor-pointer items-center gap-2">
          <input
            type="checkbox"
            name="list_ids[]"
            value={list.id}
            checked={Enum.any?(@lists.on_case, &(&1.id == list.id))}
            class="checkbox checkbox-xs"
          />
          {list.name}
        </label>
        <div class="flex gap-2">
          <button type="submit" class="btn btn-sm btn-eef">Save lists</button>
          <button type="button" class="btn btn-sm btn-ghost" phx-click="cancel_lists">Cancel</button>
        </div>
      </form>
    </.panel>
    """
  end

  attr :lists, :map, required: true

  defp selector_panel(assigns) do
    ~H"""
    <.panel>
      <:title>Selector lists</:title>
      <p class="mb-3 text-sm text-base-content/70">
        The selector lists whose patterns match one of this case's packages, and whether the case
        meets the rest of their limits. A case that joined stays on the list.
      </p>
      <p
        :if={@lists.selector_rows == []}
        id="no-selector-matches"
        class="text-sm text-base-content/60"
      >
        No selector list's patterns match this case's packages.
      </p>
      <div :if={@lists.selector_rows != []} class="overflow-x-auto">
        <table id="selector-lists" class="table table-sm">
          <thead>
            <tr>
              <th>List</th>
              <th>Matched</th>
              <th>TLP</th>
              <th>Lead</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <tr :for={row <- @lists.selector_rows} id={"selector-#{row.list.id}"}>
              <td>
                <.link
                  navigate={~p"/predisclosure-lists/#{row.list.id}"}
                  class="link link-hover font-medium"
                >
                  {row.list.name}
                </.link>
              </td>
              <td class="font-mono text-xs">
                <div :for={{pattern, value} <- row.explanation.matches}>
                  {pattern} <span class="text-base-content/50">→</span> {value}
                </div>
              </td>
              <td class={[
                "text-xs",
                row.explanation.tlp == :too_restricted && "text-[color:var(--error-ink)]"
              ]}>
                {Label.label(@lists.tlp_label)}
                <span :if={row.explanation.tlp == :ok}>within {Label.label(row.list.max_tlp)}</span>
                <span :if={row.explanation.tlp == :too_restricted}>
                  is above {Label.label(row.list.max_tlp)}
                </span>
              </td>
              <td class={[
                "text-xs",
                row.explanation.lead not in [:no_limit, :ok] && "text-[color:var(--warning-ink)]"
              ]}>
                {lead_text(row.explanation.lead)}
              </td>
              <td>
                <span class={["badge badge-sm whitespace-nowrap", elem(selector_status(row), 1)]}>
                  {elem(selector_status(row), 0)}
                </span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </.panel>
    """
  end

  defp selector_status(%{on_case?: true}), do: {"On the list", "badge-success"}

  defp selector_status(%{explanation: explanation}) do
    if Selector.taken?(explanation),
      do: {"Joins on the next sync", "badge-info"},
      else: {"Held back", "badge-warning"}
  end

  defp lead_text(:no_limit), do: "No lead limit"
  defp lead_text(:ok), do: "Within the lead"
  defp lead_text(:no_date), do: "No planned disclosure date"

  defp lead_text({:joins_at, at}), do: "Lead reached #{Calendar.strftime(at, "%Y-%m-%d %H:%M UTC")}"

  # One card per affected product. Deriving runs case-wide, so its state and
  # its button live here rather than on each card.
  defp affected_section(assigns) do
    ~H"""
    <.card_section_header title="Affected" level={:h2}>
      <:actions>
        <div class="flex items-center gap-4">
          <AffectedComponents.derivation_status
            :if={@case_record.derivation_state}
            state={@case_record.derivation_state}
            at={@case_record.derivation_cached_at}
            can_refresh={@can_refresh}
            refreshing={@refreshing}
          />
          <div :if={@mode != :view} class="dropdown dropdown-end">
            <div
              tabindex="0"
              role="button"
              class="link link-hover text-primary cursor-pointer text-xs"
            >
              Add package ▾
            </div>
            <ul
              tabindex="0"
              class="dropdown-content menu menu-sm bg-base-100 border border-base-300 rounded-box z-10 w-44 p-1 shadow"
            >
              <li><button phx-click="new_child" phx-value-type="package_otp">Erlang/OTP</button></li>
              <li><button phx-click="new_child" phx-value-type="package_elixir">Elixir</button></li>
              <li><button phx-click="new_child" phx-value-type="package_gleam">Gleam</button></li>
              <li><button phx-click="new_child" phx-value-type="package">Custom package</button></li>
            </ul>
          </div>
        </div>
      </:actions>
    </.card_section_header>

    <div class="space-y-4">
      <.affected_package_card
        :for={package <- @case_record.affected_packages}
        package={package}
        mode={@mode}
        marks={@marks}
      />

      <p :if={@case_record.affected_packages == []} class="text-sm text-base-content/60">
        No affected packages yet.
      </p>

      <.inline_suggestions
        case_record={@raw_case_record}
        section_id="affected"
        current_user={@current_user}
        can_resolve={@can_resolve}
      />
    </div>
    """
  end

  # One card per affected product, in one shape. Channels are always visible —
  # they are what the section is for — while boundary facts and program files
  # fold away without taking their headers, counts or buttons with them, so no
  # verb is ever behind a toggle. Editing the product's own fields opens the
  # shared child modal, like every other edit in the section.
  attr :package, :map, required: true
  attr :mode, :atom, required: true
  attr :marks, :map, required: true

  defp affected_package_card(assigns) do
    channels = Display.channel_derivations(assigns.package)

    assigns =
      assign(assigns,
        channels: channels,
        shared_pending?: shared_pending?(channels),
        card_warnings: card_warnings(assigns.package, channels),
        editable?:
          assigns.mode != :view and assigns.package.id not in assigns.marks.phantom and
            assigns.package.id not in assigns.marks.deleted
      )

    ~H"""
    <.panel>
      <:title>
        Affected — {@package.vendor} / {@package.product}
        <%!-- Which product is behind, when the section header says the case as
              a whole is. Silent while a product is as derived as it can be. --%>
        <AffectedComponents.derivation_marker state={@package.derivation_state} />
      </:title>
      <:actions>
        <.proposal_marks row_id={@package.id} marks={@marks} />
        <button
          :if={@editable?}
          class="link link-hover text-primary"
          phx-click="edit_child"
          phx-value-type="package"
          phx-value-id={@package.id}
        >
          Edit
        </button>
        <button
          :if={@editable?}
          class="link link-hover text-base-content/50 hover:text-error"
          phx-click="remove_child"
          phx-value-type="package"
          phx-value-id={@package.id}
          data-confirm={
            if @mode == :propose,
              do: "Propose removing this package?",
              else: "Remove this package with all its channels and boundary facts?"
          }
        >
          {if @mode == :propose, do: "Propose removal", else: "Remove"}
        </button>
      </:actions>

      <AffectedComponents.product_meta
        repo_url={@package.repo_url}
        notes={product_notes(@package)}
      />

      <%!-- Whatever makes every range below suspect is stated once here rather
            than repeated on each channel: a derivation that no longer matches
            the facts, a problem deriving, or a fix every channel is waiting on. --%>
      <p :if={@card_warnings != []} class="mb-2 text-xs text-warning">
        ⚠ {Enum.join(@card_warnings, " · ")}
      </p>

      <.card_section_header title="Ships as">
        <:actions>
          <button
            :if={@mode != :view and @package.id not in @marks.phantom}
            class="link link-hover text-primary text-xs"
            phx-click="new_child"
            phx-value-type="channel"
            phx-value-affected_package_id={@package.id}
          >
            {if @mode == :propose, do: "Propose a channel", else: "Add channel"}
          </button>
        </:actions>
      </.card_section_header>

      <div class="space-y-4">
        <AffectedComponents.channel_block
          :for={{channel, derived} <- @channels}
          id={"channel-#{channel.id}"}
          purl={channel.purl}
          fallback={channel.domain || channel.name}
          subpath={channel.subpath}
          versions={derived.versions}
          default_status={derived.default_status}
          timeline={derived.timeline}
          timeline_id={"channel-timeline-#{channel.id}"}
          muted={channel.id in @marks.deleted}
        >
          <:badges>
            <span :if={Display.overridden_note(channel) != ""} class="badge badge-warning badge-xs">
              {Display.overridden_note(channel)}
            </span>
            <.proposal_marks row_id={channel.id} marks={@marks} />
          </:badges>
          <:actions :if={@mode != :view}>
            <.row_actions
              row_id={channel.id}
              type="channel"
              noun="channel"
              mode={@mode}
              marks={@marks}
            />
          </:actions>
          <%!-- A pending fix every channel shares is already stated on the
                card, so only a problem peculiar to this channel repeats here. --%>
          <:problem :if={derived.issues != [] or (derived.pending? and not @shared_pending?)}>
            <p class="mt-1 text-xs text-warning">
              ⚠ {channel_problem(derived)}
            </p>
          </:problem>
        </AffectedComponents.channel_block>
      </div>

      <p :if={@package.channels == []} class="text-sm text-base-content/60">
        Nowhere to ship yet — add the registries and repositories this product is published
        through.
      </p>

      <.disclosure
        id={"affected-boundary-#{@package.id}"}
        title="Boundary facts"
        count={length(@package.version_events)}
      >
        <:actions>
          <button
            :if={@mode != :view and @package.id not in @marks.phantom}
            class="link link-hover text-primary"
            phx-click="new_child"
            phx-value-type="event"
            phx-value-affected_package_id={@package.id}
          >
            {if @mode == :propose, do: "Propose a boundary", else: "Add boundary"}
          </button>
        </:actions>
        <:empty>Where the flaw entered and left this product — no facts recorded yet.</:empty>

        <AffectedComponents.boundary_fact
          :for={event <- @package.version_events}
          event={event.event}
          reference={Display.boundary_label(event)}
          title={event.commit_sha}
          scope={event.package_channel_id && scoped_channel_label(@package, event)}
          note={event.note}
          muted={event.id in @marks.deleted}
        >
          <:badges><.proposal_marks row_id={event.id} marks={@marks} /></:badges>
          <:actions :if={@mode != :view}>
            <.row_actions
              row_id={event.id}
              type="event"
              noun="boundary fact"
              mode={@mode}
              marks={@marks}
            />
          </:actions>
        </AffectedComponents.boundary_fact>
      </.disclosure>

      <.disclosure
        id={"affected-files-#{@package.id}"}
        title="Program files"
        count={length(@package.program_files)}
      >
        <:empty>The files carrying the flaw — none recorded yet.</:empty>
        <AffectedComponents.program_file
          :for={file <- @package.program_files}
          path={file.path}
          modules={file.modules}
          routines={file.routines}
        />
      </.disclosure>
    </.panel>
    """
  end

  # Standing exceptions that change how a product's versions are read.
  defp product_notes(package) do
    Enum.filter(
      [
        package.allow_unreleased_fix && "allows unreleased fixes",
        package.allow_unreleased_intro && "allows unreleased intros",
        package.repo_unreachable && "repository unreachable",
        !package.include_prereleases && "pre-releases excluded"
      ],
      & &1
    )
  end

  # Whether every channel is waiting on the same unreleased fix, in which case
  # it is the product's problem rather than one channel's and belongs at the
  # top of the card instead of under each set of ranges.
  defp shared_pending?([]), do: false

  defp shared_pending?(channels) do
    Enum.all?(channels, fn {_channel, derived} -> derived.pending? end)
  end

  defp card_warnings(package, channels) do
    pending =
      if shared_pending?(channels), do: ["a fix has no containing release yet"], else: []

    Display.derivation_issues(package) ++ pending
  end

  defp channel_problem(%{issues: [_ | _] = issues}), do: Enum.join(issues, " · ")
  defp channel_problem(_pending), do: "fix has no containing release yet"

  attr :id, :string, required: true
  attr :heading, :string, required: true
  attr :type, :string, required: true
  attr :add_label, :string, required: true
  attr :rows, :list, required: true
  attr :mode, :atom, required: true
  attr :marks, :map, required: true, doc: "phantom/deleted row-id sets from the projection"

  attr :sort_event, :string,
    default: nil,
    doc: "enables drag & drop reordering, pushing this event with the row ids"

  attr :bullet?, :boolean,
    default: true,
    doc: "marks each row of a list that is not sortable with a dot"

  attr :raw_case_record, :map, required: true
  attr :current_user, :map, required: true
  attr :can_resolve, :boolean, required: true

  attr :has_footer?, :boolean,
    default: false,
    doc: "whether the footer slot will render anything — suppresses the empty state"

  slot :row, required: true
  slot :footer, doc: "read-only content below the editable rows (e.g. derived references)"

  defp rows_section(assigns) do
    assigns =
      assign(assigns,
        sortable: assigns.mode == :edit and assigns.sort_event != nil,
        editable_rows: Map.fetch!(@children, assigns.type).edit?
      )

    ~H"""
    <.panel id={@id}>
      <:title>{@heading}</:title>
      <:actions>
        <button
          :if={@mode != :view}
          class="link link-hover text-primary"
          phx-click="new_child"
          phx-value-type={@type}
        >
          {@add_label}
        </button>
      </:actions>
      <ul
        id={"#{@id}-rows"}
        class="space-y-1"
        phx-hook={@sortable && "DragSort"}
        data-sort-event={@sortable && @sort_event}
      >
        <li
          :for={row <- @rows}
          id={"#{@id}-row-#{row.id}"}
          class="flex items-start justify-between gap-2 py-1 border-b border-base-200"
          data-drag-id={@sortable && row.id}
        >
          <div class={[
            "flex min-w-0 flex-1 items-start gap-2",
            row.id in @marks.deleted && "line-through opacity-60"
          ]}>
            <span
              :if={@sortable}
              data-drag-handle
              class="cursor-grab text-base-content/40 select-none"
              title="Drag to reorder"
            >
              ⠿
            </span>
            <.row_bullet :if={@bullet? and not @sortable} class="mt-[0.45rem]" />
            <div class="min-w-0 flex-1">{render_slot(@row, row)}</div>
            <.proposal_marks row_id={row.id} marks={@marks} />
          </div>
          <div
            :if={@mode != :view and row.id not in @marks.phantom and row.id not in @marks.deleted}
            class="flex gap-1 shrink-0"
          >
            <button
              :if={@editable_rows}
              class="btn btn-ghost btn-xs"
              phx-click="edit_child"
              phx-value-type={@type}
              phx-value-id={row.id}
            >
              Edit
            </button>
            <button
              class="btn btn-ghost btn-xs text-error"
              phx-click="remove_child"
              phx-value-type={@type}
              phx-value-id={row.id}
              data-confirm={if @mode == :propose, do: "Propose removing this row?", else: "Remove?"}
            >
              {if @mode == :propose, do: "Propose removal", else: "Remove"}
            </button>
          </div>
        </li>
      </ul>
      <p :if={@rows == [] and not @has_footer?} class="text-sm text-base-content/60">None yet.</p>

      {render_slot(@footer)}

      <.inline_suggestions
        case_record={@raw_case_record}
        section_id={@id}
        current_user={@current_user}
        can_resolve={@can_resolve}
      />
    </.panel>
    """
  end

  attr :class, :any, default: nil

  defp row_bullet(assigns) do
    ~H"""
    <span
      aria-hidden="true"
      class={["h-[5px] w-[5px] flex-shrink-0 rounded-[1px] bg-base-content/35", @class]}
    ></span>
    """
  end

  # The references the record adds for itself. They are not rows: nothing here
  # is editable, sortable or removable, so they sit below the stored list under
  # their own rule rather than mixing into it.
  attr :refs, :list, required: true

  defp derived_references(assigns) do
    ~H"""
    <div :if={@refs != []} class="mt-2 border-t border-dashed border-base-300 pt-2">
      <p class="mb-1 text-[0.62rem] font-bold uppercase tracking-wide text-base-content/50">
        added on publish
      </p>
      <div :for={ref <- @refs} class="flex items-start gap-2 py-0.5 text-sm opacity-70">
        <.row_bullet class="mt-[0.45rem]" />
        <span class="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 gap-y-1">
          <CveView.reference url={ref.url} tags={ref.tags} name={ref.name} pills={:all} />
        </span>
      </div>
    </div>
    """
  end

  # Resolved suggestions (accepted, declined, superseded, withdrawn) are not
  # in the mock; kept reachable via one collapsed, quiet disclosure at the
  # bottom of the center column, out of the way — an interim placement
  # pending a dedicated Suggestions surface (see the design note).
  attr :case_record, :map, required: true
  attr :current_user, :map, required: true
  attr :can_resolve, :boolean, required: true

  defp resolved_suggestions_disclosure(assigns) do
    ~H"""
    <details id="resolved-suggestions">
      <summary class="cursor-pointer text-sm text-base-content/60">
        Resolved suggestions ({length(resolved_proposals(@case_record))})
      </summary>
      <div class="mt-2 space-y-3">
        <.resolved_proposal_card
          :for={proposal <- resolved_proposals(@case_record)}
          proposal={proposal}
        />
      </div>
    </details>
    """
  end

  defp assignments_section(assigns) do
    ~H"""
    <.panel>
      <:title>People</:title>
      <.people_list
        people={people_rows(@case_record, @current_user)}
        invites={invite_rows(@case_record, @current_user)}
      />

      <button
        :if={
          Cases.can_assign_case_user?(@current_user, %{case_id: @case_record.id}) or
            Cases.can_grant_case_access?(@current_user, @case_record, nil, nil)
        }
        class="btn btn-outline btn-sm mt-3"
        phx-click="open_people_picker"
      >
        Add someone
      </button>
    </.panel>
    """
  end

  defp people_rows(case_record, actor) do
    for assignment <- case_record.assignments do
      %{
        row_id: assignment.id,
        user: assignment.user,
        variant: person_variant(case_record, assignment),
        global_role: global_role(assignment.user),
        role: assignment.role,
        can_set_role?: Cases.can_set_case_assignment_role?(actor, assignment, :observer),
        can_remove?: Cases.can_unassign_case_user?(actor, assignment)
      }
    end
  end

  defp invite_rows(case_record, actor) do
    for invite <- case_record.invites do
      %{
        row_id: invite.id,
        strategy: invite.strategy,
        username: invite.username,
        role: invite.role,
        email_status: invite.email_status,
        email: invite_email(invite),
        can_withdraw?: Cases.can_withdraw_case_invite?(actor, invite)
      }
    end
  end

  # A user's role is POC-or-self; everyone else gets a forbidden marker.
  defp global_role(%{role: role}) when role in [:poc, :supporter], do: role
  defp global_role(_user), do: nil

  # The address is a POC-only field; everyone else gets a forbidden marker.
  defp invite_email(%{email: %Ash.CiString{} = email}), do: to_string(email)
  defp invite_email(_invite), do: nil

  @picker_limit 8

  # The accounts a picker offers for a query: the ones the actor may see,
  # points of contact and supporters first. One past the limit is fetched so
  # the picker can say the list is cut, without counting the rest.
  defp account_search(socket, query, selected \\ nil, exclude_ids \\ []) do
    query = String.trim(query || "")

    {users, rest} =
      query
      |> Accounts.search_users!(%{exclude_ids: exclude_ids},
        actor: socket.assigns.current_user,
        query: [limit: @picker_limit + 1],
        load: [:display_name, :avatar_url, :github_username, :hex_username, :role]
      )
      |> Enum.split(@picker_limit)

    %{
      query: query,
      users: users,
      more?: rest != [],
      selected: Enum.find_value(users, &(&1.id == selected && selected))
    }
  end

  defp assignee_search(socket, query, selected \\ nil) do
    assigned_ids = Enum.map(socket.assigns.case_record.assignments, & &1.user_id)
    account_search(socket, query, selected, assigned_ids)
  end

  # A picker shows its account form while there is anyone to offer: the
  # untyped search found someone, or a typed one is being narrowed.
  defp offers_accounts?(%{query: query, users: users}), do: query != "" or users != []

  attr :search, :map, required: true
  attr :grant_form, Form, required: true
  attr :can_assign, :boolean, required: true

  defp people_picker_modal(assigns) do
    ~H"""
    <.modal id="people-picker-modal" title="Add someone to the case" on_cancel="cancel_people_picker">
      <div class="space-y-4">
        <form
          :if={@can_assign and offers_accounts?(@search)}
          id="assign-user-form"
          phx-change="search_assignee"
          phx-submit="assign_user"
          class="rounded-lg border border-base-300 bg-base-200 p-3"
        >
          <p class="mb-2 text-sm font-semibold">Someone with an account</p>
          <.user_picker
            id="assignee-picker"
            query={@search.query}
            users={@search.users}
            selected={@search.selected}
            more?={@search.more?}
          />
          <div class="mt-2 flex items-end justify-end gap-2">
            <label class="flex flex-1 flex-col gap-1 text-xs text-base-content/60">
              Role on the case
              <select
                id="assignee-role"
                name="role"
                class="select select-bordered select-sm w-full"
              >
                <option :for={{label, value} <- case_role_options()} value={value}>{label}</option>
              </select>
            </label>
            <button type="submit" class="btn btn-eef btn-sm">Add</button>
          </div>
        </form>

        <.form
          for={@grant_form}
          id="grant-access-form"
          phx-change="validate_grant"
          phx-submit="grant_by_handle"
          class="rounded-lg border border-base-300 p-3"
        >
          <p class="text-sm font-semibold">Someone by their handle</p>
          <p class="mb-2 text-xs text-base-content/60">
            They join the case as soon as they sign in here. One email with a
            sign-in link goes to the address hex.pm holds for them, or the
            public address on their GitHub profile.
          </p>
          <div class="grid grid-cols-[auto_1fr] items-start gap-2">
            <.input
              field={@grant_form[:strategy]}
              type="select"
              options={[{"GitHub", "github"}, {"hex.pm", "hex"}]}
              class="select select-bordered select-sm"
            >
              <:label>Provider</:label>
            </.input>
            <.input
              field={@grant_form[:username]}
              type="text"
              required
              placeholder="octocat"
              class="input input-bordered input-sm w-full font-mono"
            >
              <:label>Username</:label>
            </.input>
          </div>
          <.input
            field={@grant_form[:role]}
            type="select"
            options={case_role_options()}
            class="select select-bordered select-sm w-full"
          >
            <:label>Role on the case</:label>
            <:description>
              A maintainer's email asks for a response within 14 days.
            </:description>
          </.input>
          <.input
            field={@grant_form[:email]}
            type="email"
            class="input input-bordered input-sm w-full"
          >
            <:label>Email</:label>
            <:description>Only when the account lists no address.</:description>
          </.input>
          <.input field={@grant_form[:skip_email]} type="checkbox" class="checkbox checkbox-xs">
            <:label>Send no email</:label>
            <:description>Only when the account lists no address and none can be found.</:description>
          </.input>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-eef-quiet btn-sm">Add</button>
          </div>
        </.form>
      </div>

      <:actions>
        <button type="button" class="btn btn-ghost btn-sm" phx-click="cancel_people_picker">
          Close
        </button>
      </:actions>
    </.modal>
    """
  end

  defp grant_form(socket) do
    socket.assigns.case_record
    |> AshPhoenix.Form.for_update(:grant_access, as: "grant", actor: socket.assigns.current_user)
    |> to_form()
  end

  attr :search, :map, required: true

  attr :account_form, Form, required: true, doc: "the credit for someone with an account"
  attr :credit_form, Form, required: true, doc: "the credit for someone by handle or name"

  defp credit_picker_modal(assigns) do
    ~H"""
    <.modal id="credit-picker-modal" title="Add a credit" on_cancel="cancel_credit_picker">
      <div class="space-y-4">
        <.form
          :if={offers_accounts?(@search)}
          for={@account_form}
          id="credit-user-form"
          phx-change="search_credit_account"
          phx-submit="credit_user"
          class="rounded-lg border border-base-300 bg-base-200 p-3"
        >
          <p class="text-sm font-semibold">Someone with an account</p>
          <p class="mb-2 text-xs text-base-content/60">
            Credited as they asked to be on their account page.
          </p>
          <.user_picker
            id="credit-account-picker"
            name={@account_form[:user_id].name}
            query={@search.query}
            users={@search.users}
            selected={@search.selected}
            more?={@search.more?}
          />
          <p
            :for={message <- translate_errors(@account_form.errors, :name)}
            class="text-error text-sm mt-1"
          >
            {message}
          </p>
          <div class="mt-2">
            <.credit_types_input field={@account_form[:credit_types]} />
          </div>
          <div class="flex justify-end">
            <button type="submit" class="btn btn-eef btn-sm">Add</button>
          </div>
        </.form>

        <.form
          for={@credit_form}
          id="credit-handle-form"
          phx-change="validate_credit"
          phx-submit="credit_by_handle"
          class="rounded-lg border border-base-300 p-3"
        >
          <p class="text-sm font-semibold">Someone by their handle, or by name</p>
          <p class="mb-2 text-xs text-base-content/60">
            A handle is checked at its provider. When it belongs to an account
            here, the credit takes the name that account asked for; otherwise
            the name on the profile, or the one you enter.
          </p>
          <div class="grid grid-cols-[auto_1fr] items-start gap-2">
            <.input
              id="credit_strategy"
              name="credit[strategy]"
              value={@credit_form.params["strategy"] || "github"}
              type="select"
              options={[{"GitHub", "github"}, {"hex.pm", "hex"}]}
              class="select select-bordered select-sm"
            >
              <:label>Provider</:label>
            </.input>
            <.input
              id="credit_username"
              name="credit[username]"
              value={@credit_form.params["username"]}
              errors={translate_errors(@credit_form.errors, :handles)}
              type="text"
              placeholder="octocat"
              class="input input-bordered input-sm w-full font-mono"
            >
              <:label>Username (optional)</:label>
            </.input>
          </div>
          <div class="grid sm:grid-cols-2 gap-x-4">
            <.input
              field={@credit_form[:name]}
              type="text"
              class="input input-bordered input-sm w-full"
            >
              <:label>Name</:label>
              <:description>Only when the account and profile list none.</:description>
            </.input>
            <.input
              field={@credit_form[:organization]}
              type="text"
              class="input input-bordered input-sm w-full"
            >
              <:label>Organization (optional)</:label>
            </.input>
          </div>
          <.credit_types_input field={@credit_form[:credit_types]} />
          <div class="flex justify-end">
            <button type="submit" class="btn btn-eef-quiet btn-sm">Add</button>
          </div>
        </.form>
      </div>

      <:actions>
        <button type="button" class="btn btn-ghost btn-sm" phx-click="cancel_credit_picker">
          Close
        </button>
      </:actions>
    </.modal>
    """
  end

  defp credit_picker_form(socket, as) do
    CaseCredit
    |> AshPhoenix.Form.for_create(:add, as: as, actor: socket.assigns.current_user)
    |> to_form()
  end

  defp credit_account_params(params, socket) do
    params
    |> Map.get("credit_account", %{})
    |> ChildParams.credit_types()
    |> Map.put("case_id", socket.assigns.case_record.id)
  end

  defp credit_by_handle_params(params, socket) do
    handles =
      case String.trim(params["username"] || "") do
        "" -> []
        username -> [%{"strategy" => params["strategy"], "username" => username}]
      end

    params
    |> ChildParams.credit_types()
    |> Map.put("handles", handles)
    |> Map.put("case_id", socket.assigns.case_record.id)
  end

  # A phantom row from a proposal has no account loaded.
  defp credit_user(%{user: %Varsel.Accounts.User{} = user}), do: user
  defp credit_user(_credit), do: nil

  # The mock's two avatar color variants, applied by assignment order (only
  # cosmetic — nothing tracks a "primary" assignee).
  defp person_variant(case_record, assignment) do
    if Enum.at(case_record.assignments, 0) == assignment, do: :a, else: :b
  end

  defp child_modal(assigns) do
    ~H"""
    <.modal id="child-modal" title={@child_form.title} on_cancel="cancel_child">
      <.child_form
        child_form={@child_form}
        mode={@mode}
        catalog_options={@catalog_options}
        id="child-form"
        phx-change="validate_child"
        phx-submit="submit_child"
      >
        <:actions>
          <div class="modal-action">
            <button type="button" class="btn btn-ghost btn-sm" phx-click="cancel_child">
              Cancel
            </button>
            <button type="submit" class="btn btn-primary btn-sm">
              {if @child_form.propose?, do: "Propose", else: "Save"}
            </button>
          </div>
        </:actions>
      </.child_form>
    </.modal>
    """
  end

  # Which of the named forms a child row opens, and what each of them needs
  # beyond the changeset itself.
  attr :child_form, :map, required: true
  attr :mode, :atom, required: true
  attr :catalog_options, :any, required: true
  attr :rest, :global
  slot :actions

  defp child_form(%{child_form: %{type: "package"}} = assigns) do
    ~H"""
    <.affected_package_form
      form={@child_form.form}
      propose?={@child_form.propose?}
      repo_url_locked?={Map.get(@child_form, :repo_url_locked?, false)}
      {@rest}
    >
      <:actions>{render_slot(@actions)}</:actions>
    </.affected_package_form>
    """
  end

  defp child_form(%{child_form: %{type: "package_" <> preset}} = assigns) do
    assigns = assign(assigns, :preset, String.to_existing_atom(preset))

    ~H"""
    <.preset_package_form
      form={@child_form.form}
      preset={@preset}
      propose?={@child_form.propose?}
      {@rest}
    >
      <:actions>{render_slot(@actions)}</:actions>
    </.preset_package_form>
    """
  end

  defp child_form(%{child_form: %{type: "channel"}} = assigns) do
    ~H"""
    <.channel_form form={@child_form.form} propose?={@child_form.propose?} {@rest}>
      <:actions>{render_slot(@actions)}</:actions>
    </.channel_form>
    """
  end

  defp child_form(%{child_form: %{type: "event"}} = assigns) do
    ~H"""
    <.version_event_form
      form={@child_form.form}
      channel_options={@child_form.channel_options}
      propose?={@child_form.propose?}
      {@rest}
    >
      <:actions>{render_slot(@actions)}</:actions>
    </.version_event_form>
    """
  end

  defp child_form(%{child_form: %{type: "reference"}} = assigns) do
    ~H"""
    <.reference_form form={@child_form.form} propose?={@child_form.propose?} {@rest}>
      <:actions>{render_slot(@actions)}</:actions>
    </.reference_form>
    """
  end

  defp child_form(%{child_form: %{type: "credit"}} = assigns) do
    ~H"""
    <.credit_form form={@child_form.form} propose?={@child_form.propose?} {@rest}>
      <:actions>{render_slot(@actions)}</:actions>
    </.credit_form>
    """
  end

  defp child_form(%{child_form: %{type: "weakness"}} = assigns) do
    ~H"""
    <.weakness_form
      form={@child_form.form}
      catalog_options={@catalog_options}
      propose?={@child_form.propose?}
      {@rest}
    >
      <:actions>{render_slot(@actions)}</:actions>
    </.weakness_form>
    """
  end

  defp child_form(%{child_form: %{type: "metric"}} = assigns) do
    ~H"""
    <.metric_form form={@child_form.form} propose?={@child_form.propose?} {@rest}>
      <:actions>{render_slot(@actions)}</:actions>
    </.metric_form>
    """
  end

  defp child_form(%{child_form: %{type: "impact"}} = assigns) do
    ~H"""
    <.impact_form
      form={@child_form.form}
      catalog_options={@catalog_options}
      propose?={@child_form.propose?}
      {@rest}
    >
      <:actions>{render_slot(@actions)}</:actions>
    </.impact_form>
    """
  end

  # Board C opens a package's own field edit (vendor/product/repo/program
  # files) in place inside its expanded card, not the centered child modal —
  # true only for an *update* form (a brand-new package still has no card to
  # expand into, so "Add package" stays on the modal).

  defp update_child_form(socket, fun) do
    child_form = socket.assigns.child_form
    form = child_form.form.source |> fun.() |> to_form()
    assign(socket, child_form: %{child_form | form: form})
  end

  # Channels of the boundary's package, for scoping a fact to one channel at
  # creation (the :edit action deliberately does not re-scope).
  defp channel_options("event", %{"affected_package_id" => package_id}, socket) do
    case Enum.find(socket.assigns.case_record.affected_packages, &(&1.id == package_id)) do
      nil ->
        []

      package ->
        Enum.map(package.channels, &{Display.channel_label(package, &1), &1.id})
    end
  end

  defp channel_options(_type, _params, _socket), do: []

  defp scoped_channel_label(package, event) do
    case Enum.find(package.channels, &(&1.id == event.package_channel_id)) do
      nil -> "(removed channel)"
      channel -> Display.channel_label(package, channel)
    end
  end

  # The CWE/CAPEC catalogs back the classification datalists; load them once
  # per LiveView, only when a weakness/impact modal first opens.
  defp ensure_catalog_options(socket, type) when type in ["weakness", "impact"] do
    if socket.assigns.catalog_options do
      socket
    else
      weaknesses =
        Varsel.CWE.query_to_list_weaknesses()
        |> Ash.Query.load([:cwe_id, :name])
        |> Ash.Query.sort(:cwe_id)
        |> Ash.read!()
        |> Enum.map(&{&1.cwe_id, &1.name})

      attack_patterns =
        Varsel.CAPEC.query_to_list_attack_patterns()
        |> Ash.Query.load([:capec_id, :name])
        |> Ash.Query.sort(:capec_id)
        |> Ash.read!()
        |> Enum.map(&{&1.capec_id, &1.name})

      assign(socket, catalog_options: %{cwe: weaknesses, capec: attack_patterns})
    end
  end

  defp ensure_catalog_options(socket, _type), do: socket

  # Pushed by the DragSort hook: rewrite positions to match the new id order.
  defp reorder_rows(socket, rows, edit_fun, ids) do
    actor = socket.assigns.current_user

    result =
      ids
      |> Enum.with_index()
      |> Enum.reduce_while(:ok, fn {id, index}, :ok ->
        case move_row(rows, id, index, edit_fun, actor) do
          :ok -> {:cont, :ok}
          {:error, error} -> {:halt, {:error, error}}
        end
      end)

    socket =
      case result do
        :ok -> socket
        {:error, error} -> put_flash(socket, :error, errors_to_string(error))
      end

    {:noreply, socket}
  end

  defp move_row(rows, id, index, edit_fun, actor) do
    case Enum.find(rows, &(&1.id == id)) do
      nil ->
        # Not in the loaded list (raced with a concurrent change): skip.
        :ok

      %{position: ^index} ->
        :ok

      row ->
        case edit_fun.(row, %{position: index}, actor: actor) do
          {:ok, _row} -> :ok
          {:error, error} -> {:error, error}
        end
    end
  end

  # New references append to the end; ordering is drag & drop.
  defp put_append_position(parent, "reference", case_record) do
    next =
      case case_record.references do
        [] -> 0
        rows -> rows |> Enum.map(& &1.position) |> Enum.max() |> Kernel.+(1)
      end

    Map.put(parent, "position", next)
  end

  defp put_append_position(parent, _type, _case_record), do: parent

  # A case scores the GENERAL scenario once, so a further scenario starts blank.
  defp initial_params("metric", case_record) do
    if Enum.any?(case_record.metrics, &(&1.scenario == CaseMetric.general_scenario())),
      do: %{"scenario" => ""},
      else: %{}
  end

  defp initial_params(_type, _case_record), do: %{}

  defp modal_title(verb, title, true), do: "#{verb} #{title} (as a proposal)"
  defp modal_title(verb, title, false), do: "#{verb} #{title}"

  # The probe URL has to cast and differ from the stored one: the policy asks
  # whether the actor may change the field at all.
  defp repo_url_locked?("package", package, actor),
    do: not Cases.can_edit_affected_package?(actor, package, %{repo_url: "https://github.com/probe/probe"})

  defp repo_url_locked?(_type, _row, _actor), do: false

  # Rows in propose mode come from the projection, keyed by the same ids the
  # templates render (phantom rows carry their proposal's id and are never
  # editable, so lookups only see real rows).
  defp find_projected_row(display_case, type, id) do
    rows =
      case type do
        "package" ->
          display_case.affected_packages

        "channel" ->
          Enum.flat_map(display_case.affected_packages, & &1.channels)

        "event" ->
          Enum.flat_map(display_case.affected_packages, & &1.version_events)

        "reference" ->
          display_case.references

        "credit" ->
          display_case.credits

        "metric" ->
          display_case.metrics
      end

    Enum.find(rows, &(&1.id == id)) || raise "row #{id} not found in projection"
  end
end
