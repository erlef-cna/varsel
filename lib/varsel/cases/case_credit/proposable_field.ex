# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseCredit.ProposableField do
  @moduledoc """
  A field of a credit that a proposal may set, and the shape its value takes.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      name: "The credited person's name as a string.",
      organization: "Their affiliation as a string, or null.",
      credit_types: ~s{A non-empty list of CVE credit type strings, such as "finder" or "remediation_developer".},
      handles:
        ~s(A list of {strategy, username} objects, one per provider, such as {"strategy": "github", "username": "octocat"}.)
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :case_credit_field

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :case_credit_field
end
