# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.LiveAttachments do
  @moduledoc """
  Hands the files of a LiveView upload to an action's `attachments` argument.

  `take/2` reads each uploaded file and keeps the entry, so a submission the
  action refuses leaves the files picked. `clear/2` releases them once the
  action took them.
  """

  import Phoenix.LiveView, only: [consume_uploaded_entries: 3]

  alias Phoenix.LiveView.Socket
  alias Varsel.Cases.Attachment.Upload

  @doc "The files of upload `name`, as `Varsel.Cases.Attachment.Upload` values."
  @spec take(Socket.t(), atom()) :: [Upload.t()]
  # The path is the temp file LiveView wrote for the entry.
  # sobelow_skip ["Traversal.FileModule"]
  def take(socket, name) do
    consume_uploaded_entries(socket, name, fn %{path: path}, entry ->
      {:postpone,
       %Upload{
         filename: entry.client_name,
         content_type: entry.client_type,
         data: File.read!(path)
       }}
    end)
  end

  @doc "Releases the files of upload `name`."
  @spec clear(Socket.t(), atom()) :: Socket.t()
  def clear(socket, name) do
    consume_uploaded_entries(socket, name, fn _meta, _entry -> {:ok, nil} end)
    socket
  end
end
