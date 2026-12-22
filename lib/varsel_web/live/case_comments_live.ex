# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseCommentsLive do
  @moduledoc """
  The Comments tab of a case: the whole discussion stream, oldest first, and
  the form to add to it.

  The workspace rail shows the newest activity next to the content it is
  about. This tab is where the stream is read in full and where a comment is
  written with a preview.

  A case linked to a GitHub advisory also shows the advisory's own comments,
  read every five minutes. GitHub keeps its confidential comments out of its
  API, so that part of the stream is never complete and says so.

  A comment written here goes the other way when its author asks: the form
  offers to write it to the advisory as well.

  A comment may carry files, which the stream offers as downloads.

  Typing `@` in the form offers the people in the case to mention. The
  people a reader may see are the case's assignees and everyone who wrote in
  it, and for a POC every POC too.
  """
  use VarselWeb, :live_view

  import VarselWeb.CaseComponents, only: [attachment_input: 1, case_header: 1, comment_card: 1]

  alias Varsel.Accounts
  alias Varsel.Cases
  alias Varsel.Cases.Attachment
  alias Varsel.Cases.Comment
  alias VarselWeb.CaseLifecycle
  alias VarselWeb.LiveAttachments

  @impl Phoenix.LiveView
  def mount(%{"id" => id}, _session, socket) do
    socket =
      socket
      |> CaseLifecycle.mount(id,
        load: [
          :cve_id,
          :cve_record,
          :github_advisory_link,
          assignments: [user: [:display_name]],
          proposals: [author: [:display_name]],
          comments: [
            author: [:avatar_url, :display_name],
            reactions: [user: [:display_name]],
            attachments: [:filename, :content_type, :byte_size]
          ]
        ],
        after_fetch: &after_fetch/2,
        marks_read: [:comment_posted, :mentioned]
      )
      |> allow_upload(:attachments,
        accept: :any,
        max_entries: 10,
        max_file_size: Attachment.max_file_size()
      )

    {:ok, socket}
  end

  defp after_fetch(case_record, socket) do
    socket
    |> assign(
      page_title: case_record.title || "Case",
      comments: Enum.sort_by(case_record.comments, & &1.inserted_at, DateTime),
      can_comment: can_comment?(case_record, socket.assigns.current_user),
      mentionable: mentionable(case_record, socket.assigns.current_user)
    )
    |> assign_limits()
    |> assign_new(:form, fn -> comment_form(socket.assigns.current_user) end)
  end

  defp mentionable(case_record, actor) do
    pocs =
      Accounts.list_users!(actor: actor, query: [filter: [role: :poc]], load: [:display_name])

    case_record.assignments
    |> Enum.map(& &1.user)
    |> Enum.concat(Enum.map(case_record.comments, & &1.author))
    |> Enum.concat(Enum.map(case_record.proposals, & &1.author))
    |> Enum.concat(pocs)
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq_by(& &1.id)
    |> Enum.map(&%{id: &1.id, name: &1.display_name})
    |> Enum.sort_by(&String.downcase(&1.name))
  end

  defp assign_limits(socket) do
    assign(
      socket,
      :limits_reached,
      Cases.case_comment_limits_reached!(actor: socket.assigns.current_user)
    )
  end

  defp comment_form(actor) do
    Comment
    |> AshPhoenix.Form.for_create(:post, as: "form", actor: actor)
    |> to_form()
  end

  @impl Phoenix.LiveView
  def handle_event("validate_comment", %{"form" => params}, socket) do
    {:noreply, assign(socket, :form, AshPhoenix.Form.validate(socket.assigns.form, params))}
  end

  def handle_event("post_comment", %{"form" => params}, socket) do
    params =
      params
      |> Map.put("case_id", socket.assigns.case_record.id)
      |> Map.put("attachments", LiveAttachments.take(socket, :attachments))

    case AshPhoenix.Form.submit(socket.assigns.form, params: params) do
      {:ok, _comment} ->
        {:noreply,
         socket
         |> LiveAttachments.clear(:attachments)
         |> assign(:form, comment_form(socket.assigns.current_user))}

      {:error, form} ->
        {:noreply, socket |> assign(:form, form) |> assign_limits()}
    end
  end

  def handle_event("cancel_attachment", %{"ref" => ref}, socket) do
    {:noreply, cancel_upload(socket, :attachments, ref)}
  end

  # The comment create policy reaches the actor through the case's
  # assignments, which no row yet relates to at the strict step, so
  # `can_post_case_comment?` answers true for anyone. Reading the case asks
  # the same POC-or-assigned question about a row that exists.
  defp can_comment?(case_record, actor), do: Ash.can?({case_record, :read}, actor)

  defp cross_postable?(%{github_advisory_link: %{owner: owner, repo: repo}}) when is_binary(owner) and is_binary(repo),
    do: true

  defp cross_postable?(_case_record), do: false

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
        active={:comments}
      >
        <:actions>
          <CaseLifecycle.lifecycle_actions case_record={@case_record} current_user={@current_user} />
        </:actions>
      </.case_header>

      <.page_container class="space-y-4">
        <p :if={@case_record.github_advisory_link} class="text-xs text-base-content/60">
          <.icon name="hero-information-circle-micro" class="size-4 align-text-bottom" />
          The comments on the linked GitHub advisory are read every five minutes and shown here,
          and a comment written here can be posted back to it.
          GitHub does not serve confidential comments, so its discussion may hold more than this.
        </p>

        <div class="space-y-3">
          <.comment_card
            :for={comment <- @comments}
            row_id={"comment-#{comment.id}"}
            comment={comment}
            viewer_id={@current_user.id}
            can_react={@can_comment}
          />
          <p :if={@comments == []} class="text-sm text-base-content/60">No comments yet.</p>
        </div>

        <.panel :if={@can_comment}>
          <:title>Add a comment</:title>
          <p
            :if={@limits_reached.comments}
            id="case-comment-limited"
            class="text-sm text-[var(--warning-ink)]"
          >
            You have posted as many comments as you can for now. Try again later.
          </p>
          <.form
            :if={!@limits_reached.comments}
            for={@form}
            id="case-comment-form"
            phx-change="validate_comment"
            phx-submit="post_comment"
          >
            <.live_component
              module={VarselWeb.MarkdownInput}
              id="case-comment-body"
              field={@form[:body]}
              label="Comment"
              rows={6}
              placeholder="Write a comment…"
              flavor={:comment}
              mentionable={@mentionable}
              viewer_id={@current_user.id}
            />
            <.attachment_input
              :if={!@limits_reached.attachments}
              upload={@uploads.attachments}
              errors={translate_errors(@form.errors, :attachments)}
            />
            <p
              :if={@limits_reached.attachments}
              id="case-comment-attachments-limited"
              class="text-sm text-[var(--warning-ink)] mb-2"
            >
              You have attached files to as many comments as you can for now.
              You can still post text. Try again later to attach files.
            </p>
            <.input
              :if={cross_postable?(@case_record)}
              field={@form[:cross_post]}
              type="checkbox"
            >
              <:label>
                Also post this comment on the linked GitHub advisory. Attached files stay here.
              </:label>
            </.input>
            <p
              :for={message <- translate_errors(@form.errors, :base)}
              id="case-comment-form-error"
              class="text-sm text-[var(--error-ink)] mb-2"
            >
              {message}
            </p>
            <button type="submit" class="btn btn-eef btn-sm" phx-disable-with="Posting…">
              Comment
            </button>
          </.form>
        </.panel>
      </.page_container>

      <CaseLifecycle.lifecycle_modal
        case_record={@case_record}
        current_user={@current_user}
        modal={@lifecycle_modal}
      />
    </Layouts.app>
    """
  end
end
