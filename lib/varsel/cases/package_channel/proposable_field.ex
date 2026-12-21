# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.PackageChannel.ProposableField do
  @moduledoc """
  A field of a package channel that a proposal may set, and the shape its
  value takes.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      kind: "One of package or service.",
      purl_type: ~s{A Package URL type string, such as "hex", "npm" or "otp".},
      namespace: "The purl namespace string, or null for an unnamespaced ecosystem such as hex.",
      name: "The purl name string. A package channel needs one.",
      domain: "The domain string a service channel answers on, or null for a package channel.",
      qualifiers: ~s(An object of purl qualifiers, such as {"repository_url": "ghcr.io/org/image"}.),
      subpath: "The repository-root-relative directory the channel distributes, or null for all of it.",
      version_type: "One of semver, otp, git, date or other, or null for the purl type's default.",
      tag_prefix: ~s{The string prepended to every derived version, such as "v", or null.},
      tag_suffixes: ~s{A list of flavor suffix strings appended to every derived version. "-" is the bare version.},
      versions_override: "A list of CVE-schema version objects that replace the derived versions[], or null.",
      entry_override: "An RFC 7396 JSON Merge Patch object over the rendered affected[] entry, or null."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :package_channel_field

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :package_channel_field
end
