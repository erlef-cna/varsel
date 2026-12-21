# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.AffectedPackage.ProposableField do
  @moduledoc """
  A field of an affected package that a proposal may set, and the shape its
  value takes.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      vendor: "A string, rendered as affected[].vendor.",
      product: "A string, rendered as affected[].product.",
      repo_url: "The source repository's https:// URL, or null for a hosted service.",
      cpe: "A CPE 2.3 base string, or null for the one derived from vendor and product.",
      program_files: "A list of {path, modules, routines} objects. Paths are relative to the repository root.",
      platforms: "A list of platform strings. Rarely used.",
      allow_unreleased_fix: "A boolean: allow publishing while a fix commit is in no release yet.",
      allow_unreleased_intro: "A boolean: allow publishing while an introducing commit is in no release.",
      repo_unreachable: "A boolean: the repository no longer answers, so versions come from explicit boundaries alone.",
      include_prereleases: "A boolean: whether pre-release tags bound the derived version ranges.",
      default_status:
        "One of unaffected, unknown or affected: what the record claims about versions its ranges do not list."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :affected_package_field

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :affected_package_field
end
