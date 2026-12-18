# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.User.Preparations.Search do
  @moduledoc """
  Matches users by trigram word similarity or substring on their name and
  provider handles, and on their notification email for an actor who may see
  every user's email. Orders by best match, then role for an actor who may see
  every user's role, then display name.
  """

  use Ash.Resource.Preparation

  import Ash.Expr

  require Ash.Query
  require Ash.Sort

  @impl Ash.Resource.Preparation
  def prepare(query, _opts, context) do
    # A filter or sort written here is not checked against the field policies,
    # which only guard caller input. A field the actor cannot see on every
    # row would let the matches or their order reveal it.
    visible? = &Ash.can_see_fields?(query, context.actor, [&1], filter_is: false)

    case query |> Ash.Query.get_argument(:query) |> to_string() |> String.trim() do
      "" ->
        sort(query, nil, visible?)

      text ->
        email = if visible?.(:notification_email), do: [:notification_email], else: []

        query
        |> Ash.Query.filter(^matching([:name | email], text))
        |> sort(rank([:name, :github_username, :hex_username | email], text), visible?)
    end
  end

  # The handles match on the identities' own column, which a trigram index
  # covers. `github_username` and `hex_username` are aggregates over it.
  defp matching(fields, text) do
    pattern = "%" <> String.replace(text, ~r/[\\%_]/, "\\\\\\0") <> "%"

    handles =
      expr(
        exists(
          identities,
          strategy in ["github", "hex"] and
            (fragment("? <% (?)::text", ^text, username) or
               fragment("(?)::text ILIKE ?", username, ^pattern))
        )
      )

    fields
    |> Enum.map(fn field ->
      expr(
        fragment("? <% (?)::text", ^text, ^ref(field)) or
          fragment("(?)::text ILIKE ?", ^ref(field), ^pattern)
      )
    end)
    |> Enum.reduce(handles, &expr(^&2 or ^&1))
  end

  defp rank(fields, text) do
    fields
    |> Enum.map(&expr(fragment("coalesce(word_similarity(?, (?)::text), 0)", ^text, ^ref(&1))))
    |> Enum.reduce(&expr(fragment("greatest(?, ?)", ^&2, ^&1)))
  end

  defp sort(query, rank, visible?) do
    Ash.Query.sort(
      query,
      List.flatten([
        if(rank, do: [{Ash.Sort.expr_sort(^rank, :float), :desc}], else: []),
        if(visible?.(:role), do: [role_rank: :asc], else: []),
        [display_name: :asc, id: :asc]
      ])
    )
  end
end
