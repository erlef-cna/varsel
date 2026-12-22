# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.McpContents do
  @moduledoc """
  The MCP resource contents of attached files: one item per file, with the
  file's name and SHA-256 in `_meta`.

  An MCP host can act on an item's MIME type, for example to render it. The
  uploader declared that type and nothing checked it (`D-ATTACHMENT`). So an
  item keeps the declared type only when it is an inert one. Every other file
  goes as `application/octet-stream`.
  """

  use AshAi.McpResource.Contents

  alias AshAi.McpResource.Contents

  @text_extensions ~w(txt json)
  @blob_extensions ~w(pdf png jpg gif webp)
  @opaque_type "application/octet-stream"

  @impl Contents
  def contents(attachments, _opts, _context), do: Enum.map(attachments, &item/1)

  defp item(attachment) do
    item_opts = [
      uri: attachment.mcp_uri,
      meta: %{"filename" => attachment.filename, "sha256" => attachment.sha256}
    ]

    extensions = MIME.extensions(attachment.content_type)

    cond do
      (extension = Enum.find(extensions, &(&1 in @text_extensions))) &&
          String.valid?(attachment.data) ->
        Contents.text(attachment.data, [mime_type: MIME.type(extension)] ++ item_opts)

      extension = Enum.find(extensions, &(&1 in @blob_extensions)) ->
        Contents.blob(attachment.data, [mime_type: MIME.type(extension)] ++ item_opts)

      true ->
        Contents.blob(attachment.data, [mime_type: @opaque_type] ++ item_opts)
    end
  end
end
