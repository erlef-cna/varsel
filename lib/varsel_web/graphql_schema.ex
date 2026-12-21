# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.GraphqlSchema do
  @moduledoc false
  use Absinthe.Schema

  use AshGraphql,
    domains: [
      Varsel.Accounts,
      Varsel.CAPEC,
      Varsel.Cases,
      Varsel.CVE,
      Varsel.CWE,
      Varsel.Predisclosure,
      Varsel.SystemMessages
    ]

  import_types Absinthe.Plug.Types

  object :datetime_range do
    description "A time range that holds its lower bound but not its upper bound."
    field :lower, non_null(:datetime)
    field :upper, non_null(:datetime)
  end

  scalar :duration, description: "An ISO 8601 duration, e.g. P30D or PT12H." do
    serialize &Duration.to_iso8601/1
    parse &parse_duration/1
  end

  defp parse_duration(%Absinthe.Blueprint.Input.String{value: value}) do
    case Duration.from_iso8601(value) do
      {:ok, duration} -> {:ok, duration}
      {:error, _reason} -> :error
    end
  end

  defp parse_duration(%Absinthe.Blueprint.Input.Null{}), do: {:ok, nil}
  defp parse_duration(_input), do: :error

  query do
    # Custom Absinthe queries can be placed here
  end

  mutation do
    # Custom Absinthe mutations can be placed here
  end

  subscription do
    # Custom Absinthe subscriptions can be placed here
  end
end
