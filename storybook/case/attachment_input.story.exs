# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Storybook.Case.AttachmentInput do
  @moduledoc false
  use PhoenixStorybook.Story, :component

  alias Phoenix.LiveView.UploadConfig
  alias Phoenix.LiveView.UploadEntry
  alias Varsel.Cases.Attachment

  def function, do: &VarselWeb.CaseComponents.attachment_input/1

  def layout, do: :one_column

  def container, do: {:div, class: "w-full max-w-xl"}

  # The component reads the upload config a LiveView's `allow_upload/3`
  # builds, so the story builds one the same way.
  defp upload(entries \\ [], errors \\ []) do
    config =
      UploadConfig.build(:attachments, "phx-story-upload",
        accept: :any,
        max_entries: 10,
        max_file_size: Attachment.max_file_size()
      )

    %{config | entries: entries, errors: errors}
  end

  defp entry(ref, name, size),
    do: %UploadEntry{ref: ref, upload_ref: "phx-story-upload", client_name: name, client_size: size, valid?: true}

  def variations do
    [
      %Variation{
        id: :empty,
        description: "The picker with the limits, before any file is picked.",
        attributes: %{upload: upload()}
      },
      %Variation{
        id: :picked,
        description: "Picked files, each with its size and a button to remove it.",
        attributes: %{
          upload: upload([entry("0", "crash.log", 18_432), entry("1", "proof-of-concept.exs", 2_048)])
        }
      },
      %Variation{
        id: :errors,
        description: """
        A file over the size limit carries its error, and the action's refusal
        of the total shows under the list.
        """,
        attributes: %{
          upload: upload([entry("0", "core-dump.bin", 2_400_000)], [{"0", :too_large}]),
          errors: ["The files together are larger than 8 MiB."]
        }
      }
    ]
  end
end
