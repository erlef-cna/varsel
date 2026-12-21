# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseReference.ProposableField do
  @moduledoc """
  A field of a reference that a proposal may set, and the shape its value
  takes.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      url: "The reference's URL string.",
      name: "What the link is shown as, as a string, or null to show the URL.",
      tags: ~s{A list of CVE 5.2 reference tag strings, such as "vendor-advisory" or "patch".},
      position: "An integer: the reference's order within references[]."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :case_reference_field

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :case_reference_field
end
