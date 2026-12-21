# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.AttachmentDownload do
  @moduledoc """
  The signed, short-lived download links of attachments, and the LiveView
  events that hand them out.

  A link names one attachment, or every attachment of one comment or report,
  and the user it was made for. It is valid for five minutes.
  `VarselWeb.AttachmentController` serves it only to that user, signed in,
  and only while they may still read the files.

  The `on_mount` hook answers two events on every LiveView, each with the
  `target` list that asked:

    * `download_attachment` with an `attachment_id`;
    * `download_attachments` with a `subject` (`comment` or `report`) and
      its `subject_id`.

  It reads the files as the viewer, which is the access check, and pushes the
  link as `attachment_download` for the `.AttachmentDownload` hook in
  `VarselWeb.CaseComponents.attachment_list/1` to follow.
  """

  use VarselWeb, :verified_routes

  import Phoenix.LiveView, only: [attach_hook: 4, push_event: 3, put_flash: 3]

  alias Varsel.Cases

  @salt "attachment download"
  @max_age 300

  @typedoc "What a link downloads: one attachment, or the files of a comment or report."
  @type subject :: {:attachment | :comment | :report, Ecto.UUID.t()}

  @doc "A download path for `subject`, valid for `user_id` alone."
  @spec link_path(subject(), Ecto.UUID.t()) :: String.t()
  def link_path({kind, id}, user_id) do
    token =
      Phoenix.Token.sign(VarselWeb.Endpoint, @salt, %{
        "k" => Atom.to_string(kind),
        "i" => id,
        "u" => user_id
      })

    case kind do
      :attachment -> ~p"/attachments/#{id}/download?#{[token: token]}"
      :comment -> ~p"/attachments/comment/#{id}/archive?#{[token: token]}"
      :report -> ~p"/attachments/report/#{id}/archive?#{[token: token]}"
    end
  end

  @doc "Whether `token` is a valid link to `subject` for `user_id`."
  @spec valid?(String.t() | nil, subject(), Ecto.UUID.t()) :: boolean()
  def valid?(token, {kind, id}, user_id) when is_binary(token) do
    kind = Atom.to_string(kind)

    match?(
      {:ok, %{"k" => ^kind, "i" => ^id, "u" => ^user_id}},
      Phoenix.Token.verify(VarselWeb.Endpoint, @salt, token, max_age: @max_age)
    )
  end

  def valid?(_token, _subject, _user_id), do: false

  @doc """
  The files of `subject` that `user` may read. A single attachment comes back
  as a list of one. Nothing readable is `:error`.
  """
  @spec readable(subject(), Varsel.Accounts.User.t(), keyword()) :: {:ok, [struct()]} | :error
  def readable(subject, user, opts \\ []) do
    opts = Keyword.put(opts, :actor, user)

    subject
    |> read(opts)
    |> case do
      {:ok, %{} = attachment} -> {:ok, [attachment]}
      {:ok, [_ | _] = attachments} -> {:ok, attachments}
      _nothing -> :error
    end
  end

  defp read({:attachment, id}, opts), do: Cases.get_attachment(id, opts)
  defp read({:comment, id}, opts), do: Cases.list_comment_attachments(id, opts)
  defp read({:report, id}, opts), do: Cases.list_report_attachments(id, opts)

  def on_mount(:default, _params, _session, socket) do
    {:cont, attach_hook(socket, :attachment_download, :handle_event, &handle_event/3)}
  end

  defp handle_event("download_attachment", %{"attachment_id" => id, "target" => target}, socket),
    do: push_link(socket, {:attachment, id}, target)

  defp handle_event("download_attachments", %{"subject" => kind, "subject_id" => id, "target" => target}, socket)
       when kind in ["comment", "report"], do: push_link(socket, {String.to_existing_atom(kind), id}, target)

  defp handle_event(_event, _params, socket), do: {:cont, socket}

  defp push_link(socket, subject, target) do
    user = socket.assigns[:current_user]

    with %{} <- user, {:ok, _attachments} <- readable(subject, user) do
      {:halt,
       push_event(socket, "attachment_download", %{
         target: target,
         url: link_path(subject, user.id)
       })}
    else
      _refused -> {:halt, put_flash(socket, :error, "These files are not available to you.")}
    end
  end
end
