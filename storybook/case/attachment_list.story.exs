# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Storybook.Case.AttachmentList do
  @moduledoc false
  use PhoenixStorybook.Story, :component

  def function, do: &VarselWeb.CaseComponents.attachment_list/1

  def layout, do: :one_column

  def container, do: {:div, class: "w-full"}

  defp attachment(id, filename, content_type, byte_size),
    do: %{id: id, filename: filename, content_type: content_type, byte_size: byte_size}

  def variations do
    [
      %Variation{
        id: :one,
        description: "One file: the warning and its download button, without \"Download all\".",
        attributes: %{
          list_id: "attachments-one",
          subject: {:comment, "comment-1"},
          attachments: [attachment("att-1", "crash.log", "text/plain", 812)]
        }
      },
      %Variation{
        id: :several,
        description: "Several files offer \"Download all\" as one ZIP archive.",
        attributes: %{
          list_id: "attachments-several",
          subject: {:report, "report-1"},
          attachments: [
            attachment("att-1", "crash.log", "text/plain", 18_432),
            attachment("att-2", "proof-of-concept.exs", "text/x-elixir", 2_048),
            attachment(
              "att-3",
              "a-very-long-file-name-that-the-list-truncates-rather-than-wraps.tar.gz",
              "application/gzip",
              1_040_000
            )
          ]
        }
      },
      %Variation{
        id: :empty,
        description: "No files render nothing.",
        attributes: %{list_id: "attachments-empty", attachments: []}
      }
    ]
  end
end
