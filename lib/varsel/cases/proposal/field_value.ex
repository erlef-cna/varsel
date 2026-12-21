# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Proposal.FieldValue do
  @moduledoc """
  The value of a proposal whose field is named at runtime: any JSON value.
  The type of the field it sets casts it.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.NewType, subtype_of: :term

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :json_string

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :json_string
end
