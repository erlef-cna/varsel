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

  1. Repo-derived channels: the package's introduced/fixed commit SHAs run
     through `Varsel.Cases.Reachability`, which labels every release tag
     affected/safe from git containment and flattens them into
     `[from, until)` ranges. `Varsel.Cases.Derivation.Emit` then shapes those
     neutral ranges into each channel's `versions[]`, in the vocabulary that
     channel publishes in (semver, OTP release or per-application versions via
     `OtpVersionsTable`, or commit SHAs for the repository channel).
  2. Channel-scoped events (`package_channel_id` set, e.g. date boundaries on a
     `:service` channel) replace the repo derivation for that channel and are
     used verbatim.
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
  alias Varsel.Cases.Derivation.GitFailure
  alias Varsel.Cases.Derivation.Platform
  alias Varsel.Cases.Reachability

  @doc """
  Derives version data for an affected package. The package must have
  `:channels` and `:version_events` loaded.
  """
  @spec derive(AffectedPackage.t()) :: {:ok, map()}
  def derive(package) do
    platform = Platform.for_package(package)

    {scoped_events, global_events} =
      Enum.split_with(package.version_events, & &1.package_channel_id)

    reach = reachability(package, platform, global_events)
    {intro_shas, fix_shas} = boundary_shas(global_events)

    emit_opts = [
      intro_shas: intro_shas,
      fix_shas: fix_shas,
      descendants: reach.descendants,
      boundaries: reach.boundaries,
      default_status: package.default_status,
      fixed_ranges: reach.fixed_ranges
    ]

    channels =
      Map.new(package.channels, fn channel ->
        events = Enum.filter(scoped_events, &(&1.package_channel_id == channel.id))
        {channel.id, derive_channel(channel, reach, events, emit_opts)}
      end)

    {:ok,
     %{
       "channels" => channels,
       "cpe_matches" => cpe_matches(package, reach, emit_opts),
       "call_outs" => reach.call_outs,
       "issues" => reach.issues
     }}
  end

  # A package whose every distributed channel publishes commits (a service
  # deployed from its repository) has no release for a CPE range to name.
  defp cpe_matches(package, reach, emit_opts) do
    distributed = Enum.reject(package.channels, &(&1.kind == :service))

    if distributed != [] and Enum.all?(distributed, &(Emit.version_type(&1) == :git)) do
      Emit.git_cpe_matches(emit_opts)
    else
      Emit.cpe_matches(reach.ranges, emit_opts)
    end
  end

  defp reachability(%{repo_url: nil}, _platform, _events), do: empty_reachability()

  defp reachability(package, platform, events) do
    {intros, fixes} = boundary_shas(events)
    explicit = explicit_versions(events)

    cond do
      intros == [] and fixes == [] and explicit == [] ->
        empty_reachability()

      package.repo_unreachable ->
        unreachable_reachability(package, platform, explicit)

      true ->
        derive_from_repo(package, platform, intros, fixes, explicit)
    end
  end

  defp derive_from_repo(package, platform, intros, fixes, explicit) do
    case Reachability.derive(package.repo_url, intros, fixes,
           comparator: platform.kind,
           include_prereleases: package.include_prereleases,
           explicit_versions: explicit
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

  # Declaring the repository unreachable waives git, not the boundaries
  # themselves: with no version stated, nothing is left to bound a range.
  defp unreachable_reachability(_package, _platform, []) do
    %{
      empty_reachability()
      | issues: ["repository is unreachable and no version boundaries were given"]
    }
  end

  defp unreachable_reachability(package, platform, explicit) do
    {:ok, result} =
      Reachability.derive_from_versions(explicit,
        comparator: platform.kind,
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

  ## --------------------------------------------------------------- channels

  # Scoped ranges are asserted by hand, so the unaffected spans an `unknown`
  # default would owe cannot be derived from them.
  defp derive_channel(channel, _reach, [_ | _] = scoped_events, _emit_opts) do
    result = derive_scoped_channel(channel, scoped_events)

    result
    |> Map.put("github_ranges", Emit.github_from_versions(result["versions"]))
    |> Map.put("default_status", "unaffected")
  end

  defp derive_channel(%{kind: :service}, _reach, [], _emit_opts) do
    []
    |> channel_result(["service channels need channel-scoped version events"])
    |> Map.put("github_ranges", [])
    |> Map.put("default_status", "unaffected")
  end

  defp derive_channel(channel, reach, [], emit_opts) do
    channel
    |> Emit.channel(reach.ranges, emit_opts)
    |> Map.put("github_ranges", Emit.github(channel, reach.ranges, emit_opts))
    |> Map.put("default_status", to_string(Keyword.fetch!(emit_opts, :default_status)))
    |> Map.put("pending", reach.pending_fixes)
    |> Map.put("unreleased_intros", reach.unreleased_intros)
  end

  defp derive_scoped_channel(channel, events) do
    intro = Enum.find(events, &(&1.event == :introduced))
    fixes = Enum.filter(events, &(&1.event == :fixed))

    scoped_versions(intro, fixes, channel |> Emit.version_type() |> to_string())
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
