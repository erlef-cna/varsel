# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation do
  @moduledoc """
  Turns the stored vulnerability boundary *facts* of an affected package
  (`Varsel.Cases.VersionEvent` rows: introduced/fixed commit SHAs or explicit
  version boundaries) into the *derived* version data of every distribution
  channel — ready-to-render CVE `versions[]` objects, plus the ranges
  `cpeApplicability` covers.

  Nothing here is stored as authoritative data: results live in
  `AffectedPackage.derivation_cache` purely for previews, and publishing
  recomputes them.

  ## Pipeline

  1. Channel-scoped events (`package_channel_id` set, e.g. date boundaries on a
     `:service` channel) resolve their channel verbatim.
  2. Every other channel is resolved by a `Varsel.Cases.Derivation.Resolver`.
     The repository channel comes first: its introduced/fixed commit SHAs, the
     package-wide ones unless channel-scoped events override them, run through
     `Varsel.Cases.Reachability`. That labels every release tag affected/safe
     from git containment and flattens them into `[from, until)` ranges. Each
     later channel reads a channel resolved before it.
     `Varsel.Cases.Derivation.Emit` shapes the ranges into the vocabulary that
     channel publishes in: semver, OTP release or per-application versions via
     `OtpVersionsTable`, or commit SHAs for the repository channel.
  3. A fixed commit contained in no release is *pending*: it still bounds the
     git-versioned channel, is reported in `"pending"`, and blocks publishing
     unless the package allows unreleased fixes. An introducing commit
     contained in no release is reported in `"unreleased_intros"` and blocks
     the same way unless the package allows unreleased intros.

  ## Result shape (JSON-safe, cached in jsonb, all string keys)

      %{
        "channels" => %{
          <channel-uuid> => %{
            "versions" => [...],
            # The channel's spans as GitHub states them, each fix as a patched version.
            "github_ranges" => [
              %{"vulnerable_version_range" => _, "patched_versions" => [...]}
            ],
            "default_status" => "unaffected" | "unknown" | "affected",
            "pending" => [...],
            "unreleased_intros" => [...],
            "issues" => [...]
          }
        },
        # Either bound is nil when the range is open on that side (the preview drops it).
        "cpe_matches" => [%{"versionStartIncluding" => _, "versionEndExcluding" => _}],
        "call_outs" => [%{...}],
        "issues" => ["..."]
      }
  """

  alias Varsel.Cases.AffectedPackage
  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.Derivation.Repository
  alias Varsel.Cases.Derivation.Resolver

  # `OtpApplication` precedes `RepoTags`, which would otherwise claim the OTP
  # application channels as plain OTP release channels.
  @resolvers [
    Resolver.GitCommits,
    Resolver.ServiceDates,
    Resolver.OtpApplication,
    Resolver.RepoTags
  ]

  @doc """
  Derives version data for an affected package. The package must have
  `:channels` and `:version_events` loaded.
  """
  @spec derive(AffectedPackage.t()) :: {:ok, map()}
  def derive(package) do
    {scoped_events, events} = Enum.split_with(package.version_events, & &1.package_channel_id)
    repository_channel = Repository.channel(package)

    state = %{
      package: package,
      events: events,
      repository_channel: repository_channel,
      repository: if(repository_channel, do: nil, else: Repository.basis(package, events)),
      resolved: overrides(package, repository_channel, scoped_events)
    }

    resolved = Resolver.run(package.channels, @resolvers, state)

    repository =
      Resolver.repository(%{state | resolved: resolved}) || Repository.basis(package, [])

    {:ok,
     %{
       "channels" => Map.new(resolved, fn {id, resolution} -> {id, resolution.result} end),
       "cpe_matches" => cpe_matches(package, repository),
       "call_outs" => repository.call_outs,
       "issues" => repository.issues
     }}
  end

  # A package whose every distributed channel publishes commits (a service
  # deployed from its repository) has no release for a CPE range to name.
  defp cpe_matches(package, repository) do
    distributed = Enum.reject(package.channels, &(&1.kind == :service))
    emit_opts = Resolver.emit_opts(repository)

    if distributed != [] and Enum.all?(distributed, &(Emit.version_type(&1) == :git)) do
      Emit.git_cpe_matches(emit_opts)
    else
      Emit.cpe_matches(repository.ranges, emit_opts)
    end
  end

  ## --------------------------------------------------------------- channels

  # A channel with channel-scoped events is resolved from them alone, before any
  # resolver runs.
  defp overrides(package, repository_channel, scoped_events) do
    for channel <- package.channels,
        events = Enum.filter(scoped_events, &(&1.package_channel_id == channel.id)),
        events != [],
        into: %{} do
      basis =
        if repository_channel && channel.id == repository_channel.id,
          do: Repository.basis(package, events),
          else: override_basis(events)

      {channel.id, %{result: override_result(channel, events), basis: basis}}
    end
  end

  # Scoped ranges are asserted by hand, so the unaffected spans an `unknown`
  # default would owe cannot be derived from them.
  defp override_result(channel, events) do
    intro = Enum.find(events, &(&1.event == :introduced))
    fixes = Enum.filter(events, &(&1.event == :fixed))
    result = scoped_versions(intro, fixes, channel |> Emit.version_type() |> to_string())

    result
    |> Map.put("github_ranges", Emit.github_from_versions(result["versions"]))
    |> Map.put("default_status", "unaffected")
  end

  defp override_basis(events) do
    case Enum.find(events, &(&1.event == :introduced)) do
      nil -> nil
      intro -> override_basis(intro, Enum.filter(events, &(&1.event == :fixed)))
    end
  end

  defp override_basis(intro, fixes) do
    from = boundary_value(intro)
    fixed = Enum.map(fixes, &boundary_value/1)
    untils = if fixed == [], do: [:unbounded], else: fixed

    %{
      ranges: for(until <- untils, do: %{from: from, until: until}),
      fixed_ranges: [],
      boundaries: %{introduced: from, fixed: fixed, open?: false},
      default_status: :unaffected,
      pending: [],
      unreleased_intros: [],
      intro_shas: [],
      fix_shas: [],
      descendants: %{},
      call_outs: [],
      issues: []
    }
  end

  defp scoped_versions(nil, _fixes, _version_type) do
    channel_result([], ["channel-scoped events lack an introduced boundary"])
  end

  defp scoped_versions(intro, [], version_type) do
    channel_result([bounded_range(boundary_value(intro), "*", version_type)], [])
  end

  defp scoped_versions(intro, fixes, version_type) do
    versions =
      for fix <- fixes,
          do: bounded_range(boundary_value(intro), boundary_value(fix), version_type)

    channel_result(versions, [])
  end

  defp channel_result(versions, issues) do
    %{
      "versions" => versions,
      "pending" => [],
      "unreleased_intros" => [],
      "issues" => issues
    }
  end

  defp boundary_value(%{version: version}) when not is_nil(version), do: version
  defp boundary_value(%{commit_sha: sha}), do: sha

  defp bounded_range(from, until, version_type) do
    %{
      "version" => from,
      "lessThan" => until,
      "status" => "affected",
      "versionType" => version_type
    }
  end
end
