# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Storybook.Case.PeopleList do
  @moduledoc false
  use PhoenixStorybook.Story, :component

  def function, do: &VarselWeb.CaseComponents.people_list/1

  def layout, do: :one_column

  def container, do: {:div, class: "w-full max-w-sm"}

  defp user(name), do: %{display_name: name, avatar_url: nil}

  defp person(row_id, name, role, may_manage?) do
    %{
      row_id: row_id,
      user: user(name),
      role: role,
      can_set_role?: may_manage?,
      can_remove?: may_manage?
    }
  end

  defp invite(row_id, strategy, username, role, status, email \\ nil) do
    %{
      row_id: row_id,
      strategy: strategy,
      username: username,
      role: role,
      email_status: status,
      email: email,
      can_withdraw?: true
    }
  end

  def variations do
    [
      %Variation{
        id: :managed,
        description: """
        A POC's view: each case role is a select, each person can be removed,
        and the global roles show beside the names.
        """,
        attributes: %{
          people: [
            Map.put(person("a-1", "Ana Lima", :coordinator, true), :global_role, :poc),
            Map.put(person("a-2", "Sam Chen", :maintainer, true), :global_role, :supporter),
            person("a-3", "A Reporter With A Very Long Display Name", :observer, true)
          ],
          invites: [
            invite("i-1", :hex, "alice", :maintainer, :sent, "alice@example.com"),
            invite("i-2", :github, "octocat", :observer, :skipped)
          ]
        }
      },
      %Variation{
        id: :read_only,
        description: "An observer's view: roles read as words, and nothing can be removed.",
        attributes: %{
          people: [
            person("b-1", "Ana Lima", :coordinator, false),
            person("b-2", "Sam Chen", :maintainer, false),
            person("b-3", "Robin Reporter", :observer, false)
          ],
          invites: [
            %{invite("i-3", :github, "octocat", :observer, :pending) | can_withdraw?: false}
          ]
        }
      },
      %Variation{
        id: :empty,
        description: "Nobody on the case yet.",
        attributes: %{people: [], invites: []}
      }
    ]
  end
end
