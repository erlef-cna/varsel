# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SystemMessagesLive do
  @moduledoc """
  POC management of system messages: write a message, set when it shows,
  change it and delete it.
  """
  use VarselWeb, :live_view

  import AshPhoenix.LiveView, only: [keep_live: 4]
  import VarselWeb.CaseComponents, only: [markdown: 1]

  alias Varsel.SystemMessages
  alias Varsel.SystemMessages.SystemMessage
  alias Varsel.SystemMessages.SystemMessage.Kind

  @impl Phoenix.LiveView
  def mount(_params, _session, socket) do
    {:ok, socket}
  end

  @impl Phoenix.LiveView
  def handle_params(%{"id" => id}, _uri, socket) do
    message = SystemMessages.get_system_message!(id, actor: socket.assigns.current_user)

    form =
      message
      |> AshPhoenix.Form.for_update(:update, as: "form", actor: socket.assigns.current_user)
      |> to_form()

    {:noreply, assign(socket, page_title: "Edit system message", message: message, form: form)}
  end

  def handle_params(_params, _uri, socket) do
    socket =
      socket
      |> assign(page_title: "System messages")
      |> keep_live(:messages, &list_messages/1, subscribe: "system_message:all", results: :lose)
      |> assign_create_form()

    {:noreply, socket}
  end

  @impl Phoenix.LiveView
  def handle_event("validate", %{"form" => params}, socket) do
    {:noreply, assign(socket, form: AshPhoenix.Form.validate(socket.assigns.form, params))}
  end

  def handle_event("save", %{"form" => params}, socket) do
    case AshPhoenix.Form.submit(socket.assigns.form, params: params) do
      {:ok, _message} when socket.assigns.live_action == :edit ->
        {:noreply,
         socket
         |> put_flash(:info, "System message saved.")
         |> push_navigate(to: ~p"/system-messages")}

      {:ok, _message} ->
        {:noreply, socket |> put_flash(:info, "System message created.") |> assign_create_form()}

      {:error, form} ->
        {:noreply, assign(socket, form: form)}
    end
  end

  def handle_event("delete", %{"row_id" => id}, socket) do
    message = Enum.find(socket.assigns.messages, &(&1.id == id))

    socket =
      case SystemMessages.destroy_system_message(message, actor: socket.assigns.current_user) do
        :ok -> put_flash(socket, :info, "System message deleted.")
        {:error, _error} -> put_flash(socket, :error, "Could not delete the system message.")
      end

    {:noreply, socket}
  end

  defp list_messages(socket) do
    SystemMessages.list_system_messages!(actor: socket.assigns.current_user)
  end

  defp assign_create_form(socket) do
    form =
      SystemMessage
      |> AshPhoenix.Form.for_create(:create, as: "form", actor: socket.assigns.current_user)
      |> to_form()

    assign(socket, form: form)
  end

  defp kind_options, do: Enum.map(Kind.values(), &{Phoenix.Naming.humanize(&1), &1})

  # A datetime-local input takes no offset and no seconds. The bounds are
  # UTC, and the label says so.
  defp bound_value(form, bound) do
    case form[:shown_during].value do
      %Ash.Range{} = range -> range |> Map.fetch!(bound) |> datetime_local()
      %{} = params -> params[to_string(bound)] || params[bound]
      _none -> nil
    end
  end

  defp datetime_local(%DateTime{} = value),
    do: value |> DateTime.to_naive() |> NaiveDateTime.truncate(:second) |> NaiveDateTime.to_iso8601()

  defp datetime_local(value), do: value

  defp window_errors(form) do
    if Phoenix.Component.used_input?(form[:shown_during]),
      do: Enum.map(form[:shown_during].errors, &translate_error/1),
      else: []
  end

  defp status(%{shown_during: %Ash.Range{lower: lower, upper: upper}}, now) do
    cond do
      DateTime.before?(now, lower) -> :scheduled
      DateTime.before?(now, upper) -> :showing
      true -> :ended
    end
  end

  attr :status, :atom, required: true

  defp status_badge(%{status: :showing} = assigns), do: ~H|<span class="badge badge-success badge-sm">Showing</span>|

  defp status_badge(%{status: :scheduled} = assigns),
    do: ~H|<span class="badge badge-info badge-soft badge-sm">Scheduled</span>|

  defp status_badge(%{status: :ended} = assigns), do: ~H|<span class="badge badge-ghost badge-sm">Ended</span>|

  attr :form, Phoenix.HTML.Form, required: true
  attr :submit, :string, required: true

  defp message_form(assigns) do
    ~H"""
    <.form for={@form} id="system-message-form" phx-change="validate" phx-submit="save">
      <.live_component
        module={VarselWeb.MarkdownInput}
        id="system-message-body"
        field={@form[:body]}
        label="Message"
        rows={3}
      />
      <div class="grid gap-3 sm:grid-cols-3">
        <.input field={@form[:kind]} type="select" options={kind_options()}>
          <:label>Kind</:label>
        </.input>
        <.input
          id="system-message-shows-from"
          name={@form[:shown_during].name <> "[lower]"}
          type="datetime-local"
          value={bound_value(@form, :lower)}
          required
        >
          <:label>Shows from (UTC)</:label>
        </.input>
        <.input
          id="system-message-shows-until"
          name={@form[:shown_during].name <> "[upper]"}
          type="datetime-local"
          value={bound_value(@form, :upper)}
          required
        >
          <:label>Shows until (UTC)</:label>
        </.input>
      </div>
      <p :for={message <- window_errors(@form)} class="text-sm text-error">{message}</p>
      <button type="submit" class="btn btn-sm btn-eef mt-2">{@submit}</button>
    </.form>
    """
  end

  @impl Phoenix.LiveView
  def render(%{live_action: :edit} = assigns) do
    ~H"""
    <Layouts.app
      flash={@flash}
      current_user={@current_user}
      current_path={@current_path}
      system_messages={@system_messages}
      socket={@socket}
    >
      <.page_header>
        <:eyebrow>
          <.link navigate={~p"/system-messages"} class="link link-hover">System messages</.link>
        </:eyebrow>
        <:title>Edit system message</:title>
      </.page_header>

      <.page_container>
        <.panel>
          <:title>Message</:title>
          <.message_form form={@form} submit="Save message" />
        </.panel>
      </.page_container>
    </Layouts.app>
    """
  end

  def render(assigns) do
    assigns = assign(assigns, :now, DateTime.utc_now())

    ~H"""
    <Layouts.app
      flash={@flash}
      current_user={@current_user}
      current_path={@current_path}
      system_messages={@system_messages}
      socket={@socket}
    >
      <.page_header>
        <:eyebrow>CNA Console</:eyebrow>
        <:title>System messages</:title>
        <:subtitle>
          Notices on every page of the site, for everyone, while their time window is open.
        </:subtitle>
      </.page_header>

      <.page_container class="space-y-4">
        <.panel :if={Ash.can?({SystemMessage, :create}, @current_user)}>
          <:title>Write a message</:title>
          <.message_form form={@form} submit="Create message" />
        </.panel>

        <.list_card empty?={@messages == []}>
          <:empty>No system messages yet.</:empty>
          <ul id="system-message-list" class="divide-y divide-base-300">
            <li
              :for={message <- @messages}
              id={"system-message-row-#{message.id}"}
              class="flex flex-wrap items-start gap-4 p-4"
            >
              <div class="min-w-0 flex-1 space-y-2">
                <div class="flex flex-wrap items-center gap-2 text-xs text-base-content/70">
                  <.status_badge status={status(message, @now)} />
                  <span class="badge badge-outline badge-sm">
                    {Phoenix.Naming.humanize(message.kind)}
                  </span>
                  <span class="tabular-nums">
                    {Calendar.strftime(message.shown_during.lower, "%Y-%m-%d %H:%M")} – {Calendar.strftime(
                      message.shown_during.upper,
                      "%Y-%m-%d %H:%M"
                    )} UTC
                  </span>
                </div>
                <.markdown content={message.body} />
              </div>
              <div class="flex shrink-0 gap-1">
                <.link
                  :if={SystemMessages.can_update_system_message?(@current_user, message)}
                  navigate={~p"/system-messages/#{message.id}"}
                  class="btn btn-ghost btn-xs"
                >
                  Edit
                </.link>
                <button
                  :if={SystemMessages.can_destroy_system_message?(@current_user, message)}
                  class="btn btn-ghost btn-xs text-error"
                  phx-click="delete"
                  phx-value-row_id={message.id}
                  data-confirm="Delete this system message?"
                >
                  Delete
                </button>
              </div>
            </li>
          </ul>
        </.list_card>
      </.page_container>
    </Layouts.app>
    """
  end
end
