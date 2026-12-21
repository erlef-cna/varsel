# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseRole do
  @moduledoc """
  What a person is to one case. An invite names it, and the assignment the
  invite turns into keeps it.

  A POC or supporter on a case is a coordinator or a maintainer, never an
  observer: `Varsel.Cases.CaseAssignment` raises an observer to coordinator.
  A maintainer's invite email states the CNA's non-response policy.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      observer: "Follows the case: a reporter, or anyone else the case keeps informed.",
      maintainer: "Maintains an affected package, and is asked to fix the vulnerability.",
      coordinator: "Coordinates the case for the CNA: a POC or a supporter."
    ]

  @doc "The word the case's people list shows for a role."
  @spec label(t()) :: String.t()
  def label(:observer), do: "Observer"
  def label(:maintainer), do: "Maintainer"
  def label(:coordinator), do: "Coordinator"

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :case_role

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :case_role
end
