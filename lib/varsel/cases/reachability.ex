# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Reachability do
  @moduledoc """
  Deduces the affected version ranges of a vulnerability from git containment
  facts, treating the repository — not version numbers — as the source of truth.

  ## Model

  A release tag is **affected** iff its commit contains *some* introducing commit
  that *no* fixing commit it contains descends from, as OSV evaluates a commit
  graph. Expressed as set algebra over the tags each commit is contained by:

      affected = ⋃ intro → (tags_containing(intro) \\ ⋃ fix closing intro → tags_containing(fix))

  `derive/4` gathers those sets from the `Varsel.Cases.Derivation.GitBackend`
  (one `tags_containing/2` and one `commits_containing/3` per commit plus
  `all_tags/1` for the full version universe) and hands the pure `deduce/3` the
  tag universe and the affected set.

  ## Flattening

  `deduce/3` orders every release version onto one linear timeline by its
  semantic version (semver order; the full OTP tree, from git, totally-ordered),
  drops the leading unaffected prefix (versions predating the vulnerability),
  then cuts the timeline into maximal runs of affected versions. Each run is one
  range `[first-affected, first-safe-after)`, spanning as many minor/major lines
  as it covers — so a vulnerability affecting all of `1.3.*` and `1.4.*` yields a
  single range, not one per line. A run reaching the newest version unfixed is
  open-ended; a fix followed by a re-introduction is simply the next range.
  Non-release tags (`nightly`, `v1.19-latest`, OTP topic tags) drop out.

  The same run-cutting yields `fixed_ranges`: maximal runs of versions that
  *carry a fix*, as opposed to versions that merely never contained the
  introducing commit. The distinction matters only where unlisted versions fall
  to `unknown`, since containment-based safety is exactly what such a record
  declines to rely on.

  The output (`t:result/0`) carries the ranges, `fixed_ranges`, `pending_fixes` (a fix commit in
  no tag), `unreleased_intros` (introducing commits in no tag, with nothing else
  supplying the intro boundary), an `open?` flag (some range is unbounded),
  `prerelease_conflict` call-outs (an excluded pre-release whose status disagrees
  with its neighbours), and issues. Serialization to CVE JSON is a separate
  concern.
  """

  alias Varsel.Cases.Derivation.GitBackend
  alias Varsel.Cases.Reachability.VersionComparator

  @type kind :: VersionComparator.kind()

  @type range :: %{
          from: String.t(),
          until: String.t() | :unbounded
        }

  @type call_out :: %{
          reason: :prerelease_conflict,
          version: String.t(),
          dag_label: :affected | :safe
        }

  @type result :: %{
          ranges: [range()],
          fixed_ranges: [range()],
          boundaries: boundaries(),
          call_outs: [call_out()],
          open?: boolean(),
          pending_fixes: [String.t()],
          unreleased_intros: [String.t()],
          descendants: descendants(),
          issues: [String.t()]
        }

  @typedoc """
  For each boundary commit the repository could place, the other boundary
  commits descending from it.
  """
  @type descendants :: %{String.t() => [String.t()]}

  @typedoc """
  The vulnerability's boundaries as the version scheme sees them, rather than as
  one line: `introduced` is the version the flaw is present from, `fixed` the
  versions that resolve it, none of which implies another.

  `open?` says whether every release at or after `introduced` is accounted for —
  affected, or closed by one of the fixes. Only then can a record state the
  boundaries as one entry running to `*`; otherwise the flaw sits on part of the
  tree and the ranges say it more precisely.
  """
  @type boundaries :: %{
          introduced: String.t() | nil,
          fixed: [String.t()],
          open?: boolean()
        }

  @doc """
  Resolves a package's affected ranges from git. Gathers containment from the
  configured `GitBackend` and runs `deduce/3`.

    * `repo_url` — the repository the commits live in.
    * `intros` / `fixes` — introducing / fixing commit SHAs.
    * `opts` — see `deduce/3` (`:comparator` required, `:include_prereleases`),
      plus `:explicit_versions` (see below) and `:tag_prefix`. With a tag
      prefix, only the tags that start with it count, and each is read as the
      version after the prefix: `ueberauth_apple-v` reads
      `ueberauth_apple-v0.6.1` as `0.6.1` and drops `ueberauth_google-v0.6.1`.

  ## Explicit versions

  `:explicit_versions` carries `{event, version}` boundary facts naming releases
  git containment cannot see — a version published to the registry but never
  tagged (`boruta_auth` shipped 2.3.0/2.3.1 to Hex with no matching tag), or a
  boundary on a package whose releases are not tagged at all. Each is injected
  into the tag universe as if the tag existed, then labelled: an `:introduced`
  version marks itself *and every later release* affected up to the next fix
  released after it — the same forward propagation a real introducing commit
  gets from containment — while a `:fixed` version marks only itself safe. From
  there they flow through the normal run-cutting, so they bound ranges exactly
  like tags — which is what makes them work for a missing fix tag or a later
  range's intro, not just the earliest bound.

  An explicit version that *does* exist as a tag wins over its containment label:
  the human asserted it, so it is not second-guessed.

  `{:error, reason}` if the tag universe cannot be obtained (clone/fetch failure).
  A commit that resolves to no tag is not fatal: an unreleased intro surfaces in
  `unreleased_intros`, an unresolvable/unreleased fix in `pending_fixes`.

  ## Repositories that no longer answer

  `derive_from_versions/2` derives the same ranges from version boundaries
  alone, for a repository that has been deleted or taken private. Containment
  supplies nothing, so every boundary must be stated as a version, and the
  commits keep bounding only the channels that publish SHAs.
  """
  @spec derive(String.t(), [String.t()], [String.t()], keyword()) ::
          {:ok, result()} | {:error, term()}
  def derive(repo_url, intros, fixes, opts) do
    {prefix, opts} = Keyword.pop(opts, :tag_prefix)
    source = {repo_url, prefix}

    with {:ok, all_tags} <- GitBackend.all_tags(repo_url) do
      all_tags = scope_tags(all_tags, prefix)
      kind = Keyword.fetch!(opts, :comparator)

      {explicit, unusable_explicit} =
        opts
        |> Keyword.get(:explicit_versions, [])
        |> Enum.split_with(fn {_event, version} -> VersionComparator.release?(kind, version) end)

      opts = Keyword.delete(opts, :explicit_versions)

      intro_tags = union_containing(source, intros)
      {fix_tags, pending} = fix_containment(source, fixes)
      descendants = descendants(repo_url, Enum.uniq(intros ++ fixes))

      derived_affected =
        intros
        |> Enum.map(fn intro ->
          closing = closing(descendants, intro, fixes)
          MapSet.difference(tags_containing(source, intro), union_containing(source, closing))
        end)
        |> Enum.reduce(MapSet.new(), &MapSet.union/2)

      # A commit-derived intro is only unreleased when no explicit version
      # supplies the boundary either.
      unreleased_intros =
        if intros != [] and MapSet.size(intro_tags) == 0 and explicit_intros(explicit) == [],
          do: intros,
          else: []

      # Only tags that name a version take part. A repository may tag anything
      # — `nightly`, `latest`, a branch snapshot — and those neither bound a
      # range nor compare against one, so they are dropped before anything
      # tries to order them.
      universe =
        (all_tags ++ Enum.map(explicit, &elem(&1, 1)))
        |> Enum.uniq()
        |> Enum.filter(&VersionComparator.release?(kind, &1))

      fix_releases =
        for fix <- fixes do
          source |> tags_containing(fix) |> MapSet.filter(&VersionComparator.release?(kind, &1))
        end

      affected =
        apply_explicit(derived_affected, explicit, universe, kind, fix_releases: fix_releases)

      fixed =
        fix_tags
        |> MapSet.union(MapSet.new(for {:fixed, version} <- explicit, do: version))
        |> MapSet.difference(affected)

      result = deduce(universe, affected, Keyword.put(opts, :fixed, fixed))

      {:ok,
       %{
         result
         | pending_fixes: pending,
           unreleased_intros: unreleased_intros,
           descendants: descendants,
           issues: result.issues ++ unusable_explicit_issues(unusable_explicit)
       }}
    end
  end

  @doc """
  Derives ranges from explicit version boundaries alone, for a repository git
  can no longer be asked about.

  The tag universe is the stated versions themselves, so the result describes
  only the releases a human named: an `:introduced` version opens an affected
  run that the next `:fixed` version closes, and nothing is claimed about
  releases between them that went unmentioned. Commit boundaries do not reach
  this path at all, which is why `pending_fixes` and `unreleased_intros` come
  back empty — a SHA that cannot be placed is not pending, it is unknowable.

  Takes `:comparator` and `:include_prereleases` like `deduce/3`.
  """
  @spec derive_from_versions([{atom(), String.t()}], keyword()) :: {:ok, result()}
  def derive_from_versions(explicit_versions, opts) do
    kind = Keyword.fetch!(opts, :comparator)

    {explicit, unusable} =
      Enum.split_with(explicit_versions, fn {_event, version} ->
        VersionComparator.release?(kind, version)
      end)

    universe = explicit |> Enum.map(&elem(&1, 1)) |> Enum.uniq()

    affected = apply_explicit(MapSet.new(), explicit, universe, kind, fix_releases: [])
    fixed = MapSet.new(for {:fixed, version} <- explicit, do: version)

    result = deduce(universe, affected, Keyword.put(opts, :fixed, fixed))

    {:ok, %{result | issues: result.issues ++ unusable_explicit_issues(unusable)}}
  end

  @doc """
  The fixes that close what `intro` opened: each is the intro or descends from
  it, and none descends from another. A commit missing from `descendants` could
  not be placed in the repository and is taken to close it.
  """
  @spec closing(descendants(), String.t(), [String.t()]) :: [String.t()]
  def closing(descendants, intro, fixes) do
    closing = Enum.filter(fixes, &closes?(descendants, intro, &1))
    Enum.reject(closing, fn fix -> Enum.any?(closing, &(fix in Map.get(descendants, &1, []))) end)
  end

  defp closes?(descendants, intro, fix) do
    case descendants do
      %{^intro => below, ^fix => _below_fix} -> fix == intro or fix in below
      _unplaced -> true
    end
  end

  defp descendants(repo_url, shas) do
    for sha <- shas,
        {:ok, below} <- [GitBackend.commits_containing(repo_url, sha, List.delete(shas, sha))],
        into: %{},
        do: {sha, below}
  end

  defp explicit_intros(explicit), do: for({:introduced, version} <- explicit, do: version)

  # An explicit version the scheme cannot order bounds nothing. Saying so beats
  # letting the boundary vanish: a POC who enters an R-series tag would
  # otherwise see a range that quietly ignores what they asserted.
  defp unusable_explicit_issues(unusable_explicit) do
    for {event, version} <- unusable_explicit,
        do: "#{version} is not a version we can order, so it does not bound the #{event} boundary"
  end

  # Explicit labels are asserted, so they override containment. An `:introduced`
  # version propagates forward — it and every later release up to the next
  # explicit fix — mirroring what git containment does for a real introducing
  # commit; a `:fixed` version marks only itself safe, since later releases keep
  # the fix. Applied newest-boundary-first so an intro/fix pair cuts cleanly.
  defp apply_explicit(affected, [], _universe, _kind, _opts), do: affected

  defp apply_explicit(affected, explicit, universe, kind, opts) do
    fixes = for {:fixed, version} <- explicit, do: version

    # A fix commit closes an explicit intro only if no release at or below the
    # intro carries it already; otherwise the intro is a re-introduction after
    # that fix.
    intro_affected =
      for {:introduced, intro} <- explicit,
          closing =
            Enum.reject(Keyword.fetch!(opts, :fix_releases), fn releases ->
              Enum.any?(releases, &VersionComparator.implies?(kind, &1, intro))
            end),
          version <- universe,
          at_or_after?(kind, version, intro),
          not Enum.any?(closing, &MapSet.member?(&1, version)),
          not fixed_between?(kind, fixes, intro, version),
          do: version

    affected
    |> MapSet.union(MapSet.new(intro_affected))
    |> MapSet.difference(MapSet.new(fixes))
  end

  defp at_or_after?(kind, version, boundary) do
    VersionComparator.compare(kind, version, boundary) != :lt
  end

  # Whether an explicit fix lands in `(intro, version]` — i.e. the affected span
  # opened at `intro` is already closed by the time we reach `version`.
  defp fixed_between?(kind, fixes, intro, version) do
    Enum.any?(fixes, fn fix ->
      VersionComparator.compare(kind, fix, intro) != :lt and
        at_or_after?(kind, version, fix)
    end)
  end

  @doc """
  The pure core: given the full `all_tags` universe and the set of `affected` tag
  names, orders the releases and cuts them into affected ranges.

  Options:

    * `:comparator` (required) — `:semver` | `:otp`.
    * `:fixed` (default none) — the fix-carrying tag names; their runs come back
      as `fixed_ranges`. A name in both sets counts as affected.
    * `:include_prereleases` (default `true`) — whether pre-release tags may bound
      ranges. Excluded pre-releases are still checked and surface as
      `:prerelease_conflict` call-outs when their status disagrees with the
      surrounding releases.
  """
  @spec deduce([String.t()], MapSet.t(String.t()), keyword()) :: result()
  def deduce(all_tags, affected, opts) do
    kind = Keyword.fetch!(opts, :comparator)
    include_prereleases = Keyword.get(opts, :include_prereleases, true)
    fixed = Keyword.get(opts, :fixed, MapSet.new())

    labeled =
      for name <- Enum.uniq(all_tags), VersionComparator.release?(kind, name) do
        %{
          version: name,
          status: version_status(name, affected, fixed),
          prerelease?: VersionComparator.prerelease?(kind, name)
        }
      end

    {considered, excluded_prereleases} =
      if include_prereleases,
        do: {labeled, []},
        else: Enum.split_with(labeled, &(not &1.prerelease?))

    {ranges, fixed_ranges, has_open?} = collapse(kind, considered)

    %{
      ranges: ranges,
      fixed_ranges: fixed_ranges,
      boundaries: boundaries(kind, considered),
      call_outs: prerelease_call_outs(kind, considered, excluded_prereleases),
      open?: has_open?,
      pending_fixes: [],
      unreleased_intros: [],
      descendants: %{},
      issues: []
    }
  end

  defp version_status(name, affected, fixed) do
    cond do
      MapSet.member?(affected, name) -> :affected
      MapSet.member?(fixed, name) -> :fixed
      true -> :untouched
    end
  end

  ## ---------------------------------------------------------------- boundaries

  # The affected set stated as boundaries rather than as ranges.
  #
  # A range pairs a lower and an upper bound, which asserts an order between
  # them. OTP's scheme does not always have one: a fix on the 27 maintenance
  # branch and one on 28 lie on branches that never meet, so `27.3.4.15 → 28.0`
  # would claim a span the scheme cannot express. Boundaries state each fix on
  # its own and leave the reader's version to decide which apply.
  defp boundaries(kind, considered) do
    sorted = VersionComparator.sort(kind, considered, & &1.version)
    introduced = introduced_boundary(sorted)
    fixed = fix_boundaries(kind, sorted)

    %{
      introduced: introduced,
      fixed: fixed,
      open?: fully_covered?(kind, sorted, introduced, fixed)
    }
  end

  defp introduced_boundary(sorted) do
    Enum.find_value(sorted, fn entry -> entry.status == :affected && entry.version end)
  end

  # The safe releases that close something, reduced to those none of the others
  # already covers.
  #
  # A safe release is a fix when an affected release sits at or below it. Being
  # next on the sorted timeline is not enough: `18.0` may follow an affected
  # `17.0.0.2` there while belonging to a line the flaw never reached, and
  # publishing it as a fix would state a transition that closes nothing.
  defp fix_boundaries(kind, sorted) do
    affected = for entry <- sorted, entry.status == :affected, do: entry.version

    candidates =
      for entry <- sorted,
          entry.status != :affected,
          Enum.any?(affected, &VersionComparator.implies?(kind, &1, entry.version)),
          do: entry.version

    Enum.reject(candidates, fn version ->
      Enum.any?(candidates, fn other ->
        other != version and VersionComparator.implies?(kind, other, version)
      end)
    end)
  end

  # Whether an entry open from `introduced` would claim only releases the
  # derivation accounted for.
  #
  # The two sides ask different questions, which is the whole point. A consumer
  # matches `lessThan: "*"` on one line, so the entry claims every release above
  # its lower bound; a fix closes one only where the scheme orders the two. A
  # flaw confined to the 17.0.0 branch therefore claims 18.0 and cannot close
  # it, and must not be published open. A fix's transition also applies to a
  # release affected again above it, which would then read fixed.
  defp fully_covered?(_kind, _sorted, nil, _fixed), do: false

  defp fully_covered?(kind, sorted, introduced, fixed) do
    Enum.all?(sorted, fn entry ->
      reached_by_fix? = Enum.any?(fixed, &VersionComparator.implies?(kind, &1, entry.version))

      if entry.status == :affected,
        do: not reached_by_fix?,
        else: VersionComparator.compare(kind, entry.version, introduced) == :lt or reached_by_fix?
    end)
  end

  ## ------------------------------------------------------------ containment

  defp union_containing(source, shas) do
    Enum.reduce(shas, MapSet.new(), fn sha, acc ->
      MapSet.union(acc, tags_containing(source, sha))
    end)
  end

  # Fix tags, plus the fixes that reach no tag (unreleased / rebased -> pending).
  defp fix_containment(source, fixes) do
    {tags, pending} =
      Enum.reduce(fixes, {MapSet.new(), []}, fn sha, {tags, pending} ->
        containing = tags_containing(source, sha)

        if MapSet.size(containing) == 0,
          do: {tags, [sha | pending]},
          else: {MapSet.union(tags, containing), pending}
      end)

    {tags, Enum.reverse(pending)}
  end

  defp tags_containing({repo_url, prefix}, sha) do
    case GitBackend.tags_containing(repo_url, sha) do
      {:ok, tags} -> tags |> scope_tags(prefix) |> MapSet.new()
      {:error, _reason} -> MapSet.new()
    end
  end

  # A monorepo tags every package it holds. Its prefix picks this package's
  # tags, which are then named by their version alone.
  defp scope_tags(tags, prefix) when prefix in [nil, ""], do: tags

  defp scope_tags(tags, prefix) do
    for tag <- tags, String.starts_with?(tag, prefix), do: String.replace_prefix(tag, prefix, "")
  end

  ## ---------------------------------------------------------------- collapse

  # Flatten every version onto one linearly-ordered timeline, drop the leading
  # unaffected prefix, then cut the timeline into maximal runs of affected
  # versions. Each run is one range `[first-affected, first-safe-after)` — or
  # open-ended when it reaches the newest version unfixed.
  defp collapse(kind, labeled) do
    runs =
      kind
      |> VersionComparator.sort(labeled, & &1.version)
      |> chunk_by_status()

    ranges = ranges_from_runs(runs, :affected)

    {ranges, ranges_from_runs(runs, :fixed), Enum.any?(ranges, &(&1.until == :unbounded))}
  end

  defp chunk_by_status(sorted) do
    sorted
    |> Enum.chunk_by(& &1.status)
    |> Enum.map(fn [%{status: status} | _] = run -> {status, run} end)
  end

  # A run of `status` becomes [first, next-run's-first). The upper bound is the
  # first version of the immediately following run, whatever its status; a
  # trailing run has no follower -> :unbounded.
  defp ranges_from_runs(runs, status) do
    runs
    |> Enum.with_index()
    |> Enum.flat_map(fn
      {{^status, run}, index} -> [range_for(run, Enum.at(runs, index + 1))]
      {{_other, _run}, _index} -> []
    end)
  end

  defp range_for(run, next_run) do
    %{from: List.first(run).version, until: upper_bound(next_run)}
  end

  defp upper_bound({_status, [next | _]}), do: next.version
  defp upper_bound(nil), do: :unbounded

  ## ---------------------------------------------------------------- prereleases

  # When pre-releases are excluded, flag the surprising case: an excluded
  # pre-release that is *affected* while its own release is *safe* — i.e. the fix
  # reached the release but not the pre-release, so anyone on that pre-release is
  # still exposed but we are not reporting it. The reverse (a pre-release safe
  # below an affected release) is just the range's lower boundary, not an anomaly.
  defp prerelease_call_outs(_kind, _considered, []), do: []

  defp prerelease_call_outs(kind, considered, excluded) do
    considered_sorted = VersionComparator.sort(kind, considered, & &1.version)

    for pre <- excluded,
        pre.status == :affected,
        release = its_release(kind, considered_sorted, pre.version),
        release.status != :affected do
      %{reason: :prerelease_conflict, version: pre.version, dag_label: :affected}
    end
  end

  # The release a pre-release belongs to: the first considered release at-or-above
  # it (a pre-release sorts just below its own `x.y.z` release). `nil` when the
  # pre-release is newer than every release — then it has no line to conflict
  # with and is simply excluded.
  defp its_release(kind, considered_sorted, version) do
    Enum.find(considered_sorted, &(VersionComparator.compare(kind, &1.version, version) != :lt))
  end
end
