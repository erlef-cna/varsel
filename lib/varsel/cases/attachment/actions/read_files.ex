# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.Actions.ReadFiles do
  @moduledoc """
  Reads one attachment, or the attachments of one comment or report, with
  their bytes, as the caller.

  The read policies decide which files the caller gets. Nothing readable is
  `nil`, the same result as a subject that does not exist.
  """

  use Ash.Resource.Actions.Implementation

  alias Varsel.Cases

  @impl Ash.Resource.Actions.Implementation
  def run(input, opts, context) do
    read_opts = Keyword.put(Ash.Context.to_opts(context), :load, [:data, :mcp_uri])

    case read(opts[:subject], input.arguments, read_opts) do
      {:ok, nil} -> {:ok, nil}
      {:ok, []} -> {:ok, nil}
      {:ok, files} -> {:ok, List.wrap(files)}
      {:error, error} -> {:error, error}
    end
  end

  defp read(:attachment, %{id: id}, opts), do: Cases.get_attachment(id, Keyword.put(opts, :not_found_error?, false))

  defp read(:comment, %{comment_id: id}, opts), do: Cases.list_comment_attachments(id, opts)

  defp read(:report, %{vulnerability_report_id: id}, opts), do: Cases.list_report_attachments(id, opts)
end
