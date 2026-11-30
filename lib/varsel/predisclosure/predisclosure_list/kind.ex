# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.PredisclosureList.Kind do
  @moduledoc """
  How a pre-disclosure list gets its cases.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      manual: "A POC puts cases on the list by hand.",
      selector: "Cases whose affected packages match the list's patterns join on their own."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :predisclosure_list_kind

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :predisclosure_list_kind
end
