# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Storybook.Layout.SystemMessages do
  @moduledoc false
  use PhoenixStorybook.Story, :component

  alias Varsel.SystemMessages.SystemMessage

  def function, do: &VarselWeb.Layouts.system_messages/1

  def layout, do: :one_column

  def container, do: {:div, class: "w-full"}

  defp message(id, kind, body) do
    now = ~U[2026-12-18 10:00:00Z]

    %SystemMessage{
      id: id,
      kind: kind,
      body: body,
      shown_during: %Ash.Range{lower: now, upper: DateTime.shift(now, day: 1)},
      updated_at: now
    }
  end

  def variations do
    [
      %Variation{
        id: :kinds,
        description: "One strip per kind: info, warning, alert.",
        attributes: %{
          messages: [
            message(
              "7b0c1f5e-0000-4000-8000-000000000001",
              :info,
              "The **OSV feed** now lists withdrawn records."
            ),
            message(
              "7b0c1f5e-0000-4000-8000-000000000002",
              :warning,
              "Planned maintenance on 20 December, 08:00–09:00 UTC. [Status page](https://example.com)."
            ),
            message(
              "7b0c1f5e-0000-4000-8000-000000000003",
              :alert,
              "Publishing to MITRE fails at the moment."
            )
          ]
        }
      },
      %Variation{
        id: :long,
        description: "A message of several paragraphs. Collapsed, it shows its first line.",
        attributes: %{
          messages: [
            message("7b0c1f5e-0000-4000-8000-000000000004", :warning, """
            Sign-in with GitHub is slow today.

            - Retry after a minute.
            - Hex.pm sign-in is not affected.
            """)
          ]
        }
      },
      %Variation{
        id: :none,
        description: "No messages render nothing.",
        attributes: %{messages: []}
      }
    ]
  end
end
