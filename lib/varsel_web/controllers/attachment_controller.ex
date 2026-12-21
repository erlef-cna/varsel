# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.AttachmentController do
  @moduledoc """
  Serves attachments as downloads, at links from `VarselWeb.AttachmentDownload`:
  one file, or every file of a comment or report as a ZIP archive.

  The caller must be signed in as the user the link was made for, and must
  still be able to read the files. The response is always a download of
  opaque bytes: an uploaded file never renders in the app's origin.
  """

  use VarselWeb, :controller

  alias VarselWeb.AttachmentDownload

  @doc "Sends the attachment the link names."
  def show(conn, %{"id" => id} = params) do
    serve(conn, {:attachment, id}, params["token"], fn [attachment] ->
      {attachment.filename, attachment.data}
    end)
  end

  @doc "Sends every file of the comment or report the link names, as one ZIP archive."
  def archive(conn, %{"subject" => kind, "id" => id} = params) when kind in ["comment", "report"] do
    serve(conn, {String.to_existing_atom(kind), id}, params["token"], fn attachments ->
      {"#{kind}-#{id}-attachments.zip", zip(attachments)}
    end)
  end

  defp serve(conn, subject, token, body) do
    user = conn.assigns.current_user

    with true <- AttachmentDownload.valid?(token, subject, user.id),
         {:ok, attachments} <- AttachmentDownload.readable(subject, user, load: [:data]) do
      {filename, data} = body.(attachments)
      send_file_download(conn, filename, data)
    else
      _refused ->
        conn
        |> put_status(:forbidden)
        |> put_view(html: VarselWeb.ErrorHTML)
        |> render(:"403")
    end
  end

  defp send_file_download(conn, filename, data) do
    conn
    |> put_resp_content_type("application/octet-stream", nil)
    |> put_resp_header("content-disposition", disposition(filename))
    |> put_resp_header("x-content-type-options", "nosniff")
    |> put_resp_header("content-security-policy", "default-src 'none'; sandbox")
    |> put_resp_header("cache-control", "no-store")
    |> put_resp_header("referrer-policy", "no-referrer")
    |> put_resp_header("cross-origin-resource-policy", "same-origin")
    |> send_resp(200, data)
  end

  # A filename is the uploader's: an entry name must not climb out of the
  # folder it is unpacked into, and two files may share one name.
  defp zip(attachments) do
    {entries, _taken} =
      Enum.map_reduce(attachments, MapSet.new(), fn attachment, taken ->
        name = unique_name(entry_name(attachment.filename), taken)
        {{String.to_charlist(name), attachment.data}, MapSet.put(taken, name)}
      end)

    {:ok, {_name, archive}} = :zip.create(~c"attachments.zip", entries, [:memory])
    archive
  end

  defp entry_name(filename) do
    filename
    |> String.replace(~r/[\x00-\x1F\x7F\/\\:]/u, "_")
    |> String.trim_leading(".")
    |> case do
      "" -> "file"
      name -> name
    end
  end

  defp unique_name(name, taken, n \\ 1) do
    candidate =
      if n == 1, do: name, else: "#{Path.rootname(name)} (#{n})#{Path.extname(name)}"

    if MapSet.member?(taken, candidate), do: unique_name(name, taken, n + 1), else: candidate
  end

  # RFC 6266: an ASCII fallback for old clients, and the real name in
  # `filename*`.
  defp disposition(filename) do
    ascii =
      filename
      |> String.replace(~r/[^\x20-\x7E]|["\\\/]/u, "_")
      |> String.trim()

    ~s(attachment; filename="#{ascii}"; filename*=UTF-8''#{URI.encode(filename, &URI.char_unreserved?/1)})
  end
end
