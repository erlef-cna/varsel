# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Repository do
  @moduledoc """
  The package's source repository as a version source: which channel publishes
  it, and the ranges its boundary events give through
  `Varsel.Cases.Reachability`.
  """

  alias Varsel.Cases.AffectedPackage
  alias Varsel.Cases.Derivation.GitFailure
  alias Varsel.Cases.Derivation.Platform
  alias Varsel.Cases.Derivation.Resolver
  alias Varsel.Cases.PackageChannel.PurlType
  alias Varsel.Cases.Reachability

  @doc """
  The channel publishing the package's `repo_url`, the one
  `Varsel.Cases.AffectedPackage.Changes.AddRepositoryChannel` adds. Nil without
  a `repo_url` or after the channel was removed.
  """
  @spec channel(AffectedPackage.t()) :: Varsel.Cases.PackageChannel.t() | nil
  def channel(%{repo_url: nil}), do: nil

  def channel(package) do
    {purl_type, namespace, name, _qualifiers} = PurlType.for_repository(package.repo_url)

    Enum.find(
      package.channels,
      &match?(%{purl_type: ^purl_type, namespace: ^namespace, name: ^name}, &1)
    )
  end

  @doc """
  The basis the repository gives from `events`: their commit SHAs placed in the
  repository's tags, and their versions naming releases it never tagged.
  """
  @spec basis(AffectedPackage.t(), [Varsel.Cases.VersionEvent.t()]) ::
          Resolver.basis()
  def basis(package, events) do
    {intros, fixes} = boundary_shas(events)
    reach = reachability(package, intros, fixes, explicit_versions(events))

    %{
      ranges: reach.ranges,
      fixed_ranges: reach.fixed_ranges,
      boundaries: reach.boundaries,
      default_status: package.default_status,
      pending: reach.pending_fixes,
      unreleased_intros: reach.unreleased_intros,
      intro_shas: intros,
      fix_shas: fixes,
      descendants: reach.descendants,
      call_outs: reach.call_outs,
      issues: reach.issues
    }
  end

  defp reachability(%{repo_url: nil}, _intros, _fixes, _explicit), do: empty_reachability()
  defp reachability(_package, [], [], []), do: empty_reachability()

  defp reachability(%{repo_unreachable: true} = package, _intros, _fixes, explicit),
    do: unreachable_reachability(package, explicit)

  defp reachability(package, intros, fixes, explicit) do
    case Reachability.derive(package.repo_url, intros, fixes,
           comparator: Platform.for_package(package).kind,
           include_prereleases: package.include_prereleases,
           explicit_versions: explicit,
           tag_prefix: tag_prefix(package)
         ) do
      {:ok, result} ->
        result

      {:error, reason} ->
        %{
          empty_reachability()
          | issues: ["cannot resolve versions: #{GitFailure.message(reason)}"]
        }
    end
  end

  defp tag_prefix(package) do
    case channel(package) do
      %{tag_prefix: prefix} -> prefix
      nil -> nil
    end
  end

  # Declaring the repository unreachable waives git, not the boundaries
  # themselves: with no version stated, nothing is left to bound a range.
  defp unreachable_reachability(_package, []) do
    %{
      empty_reachability()
      | issues: ["repository is unreachable and no version boundaries were given"]
    }
  end

  defp unreachable_reachability(package, explicit) do
    {:ok, result} =
      Reachability.derive_from_versions(explicit,
        comparator: Platform.for_package(package).kind,
        include_prereleases: package.include_prereleases
      )

    result
  end

  defp empty_reachability do
    %{
      ranges: [],
      fixed_ranges: [],
      boundaries: %{introduced: nil, fixed: [], open?: false},
      call_outs: [],
      open?: false,
      pending_fixes: [],
      unreleased_intros: [],
      descendants: %{},
      issues: []
    }
  end

  # Releases the repository never tagged, which git containment cannot place. An
  # event may carry both a SHA and a version: the SHA bounds the git entry, the
  # version names the untagged release for the versioned channels.
  defp explicit_versions(events) do
    for %{version: version} = event <- events, is_binary(version), do: {event.event, version}
  end

  defp boundary_shas(events) do
    {intros, fixes} =
      events
      |> Enum.filter(& &1.commit_sha)
      |> Enum.split_with(&(&1.event == :introduced))

    {Enum.map(intros, & &1.commit_sha), Enum.map(fixes, & &1.commit_sha)}
  end
end
