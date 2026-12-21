# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.VersionEvent.ProposableField do
  @moduledoc """
  A field of a version boundary that a proposal may set, and the shape its
  value takes.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      event: "One of introduced or fixed.",
      commit_sha: "The full 40-character lowercase commit SHA of the boundary commit, or null.",
      version: "An explicit version string, for channels where commits do not apply, or null.",
      note: "Context for reviewers as a string, such as the release branch, or null."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :version_event_field

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :version_event_field
end
