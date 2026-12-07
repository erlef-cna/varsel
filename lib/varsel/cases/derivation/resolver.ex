# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Resolver do
  @moduledoc """
  Detects the versions of a channel that has no channel-scoped version events.

  A resolver claims the channels it knows how to version and resolves each
  claimed channel once its inputs exist. Inputs are the channels resolved
  before it, so one resolution informs the next: the repository channel
  resolves from the boundary commits, the OTP release channel from the
  repository channel's tags, and each OTP application channel translates the
  release channel's ranges.

  `run/3` asks the resolvers in order. The first one whose `c:applies?/2` holds
  owns the channel. After each resolution, the loop starts again from the first
  resolver, so a channel waiting on that resolution can now be resolved.
  """

  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.PackageChannel
  alias Varsel.Cases.Reachability

  @typedoc """
  A resolved channel's ranges in its own vocabulary, which a later resolver can
  translate: Reachability's shape, with the default status the ranges assume
  and the boundary commits they came from.
  """
  @type basis :: %{
          ranges: [Reachability.range()],
          fixed_ranges: [Reachability.range()],
          boundaries: Reachability.boundaries(),
          default_status: atom(),
          pending: [String.t()],
          unreleased_intros: [String.t()],
          intro_shas: [String.t()],
          fix_shas: [String.t()],
          descendants: Reachability.descendants(),
          call_outs: [Reachability.call_out()],
          issues: [String.t()]
        }

  @typedoc """
  A resolved channel: the per-channel result `Varsel.Cases.Derivation` reports,
  and the `t:basis/0` later resolvers read, or nil when nothing can build on it.
  """
  @type resolution :: %{result: map(), basis: basis() | nil}

  @typedoc """
  What resolvers read: the package, its package-wide version events, the
  repository channel, and every channel resolved so far, by id. `repository`
  is the repository's basis from the package-wide events when the package has
  no repository channel to resolve it.
  """
  @type state :: %{
          package: Varsel.Cases.AffectedPackage.t(),
          events: [Varsel.Cases.VersionEvent.t()],
          repository_channel: PackageChannel.t() | nil,
          repository: basis() | nil,
          resolved: %{String.t() => resolution()}
        }

  @doc "Whether this resolver versions `channel`. Must not depend on other resolutions."
  @callback applies?(PackageChannel.t(), state()) :: boolean()

  @doc "Whether every resolution `channel` depends on exists."
  @callback ready?(PackageChannel.t(), state()) :: boolean()

  @callback resolve(PackageChannel.t(), state()) :: resolution()

  @doc """
  Resolves every channel of `channels` that `state` has not resolved yet. A
  channel no resolver claims, or whose inputs never resolve, gets an issue.
  """
  @spec run([PackageChannel.t()], [module()], state()) :: %{String.t() => resolution()}
  def run(channels, resolvers, state) do
    claims =
      for channel <- channels,
          not Map.has_key?(state.resolved, channel.id),
          do: {channel, Enum.find(resolvers, & &1.applies?(channel, state))}

    {claimed, unclaimed} = Enum.split_with(claims, fn {_channel, resolver} -> resolver end)
    %{resolved: resolved} = resolve_claimed(resolvers, claimed, state)

    waiting =
      for {channel, _resolver} <- claimed, not Map.has_key?(resolved, channel.id), do: channel

    resolved
    |> Map.merge(Map.new(unclaimed, fn {channel, nil} -> {channel.id, unclaimed(channel)} end))
    |> Map.merge(Map.new(waiting, &{&1.id, issue("the channel these versions derive from has no versions")}))
  end

  defp resolve_claimed(resolvers, claimed, state) do
    case next_ready(resolvers, claimed, state) do
      nil ->
        state

      {channel, resolver} = claim ->
        state = put_in(state, [:resolved, channel.id], resolver.resolve(channel, state))
        resolve_claimed(resolvers, List.delete(claimed, claim), state)
    end
  end

  defp next_ready(resolvers, claimed, state) do
    Enum.find_value(resolvers, fn resolver ->
      Enum.find(claimed, fn {channel, owner} ->
        owner == resolver and resolver.ready?(channel, state)
      end)
    end)
  end

  defp unclaimed(%{kind: :service}), do: issue("service channels need channel-scoped version events")

  defp unclaimed(_channel), do: issue("no version source applies to this channel")

  defp issue(message) do
    %{
      result: %{
        "versions" => [],
        "github_ranges" => [],
        "default_status" => "unaffected",
        "pending" => [],
        "unreleased_intros" => [],
        "issues" => [message]
      },
      basis: nil
    }
  end

  @doc """
  The repository's basis: the resolved repository channel's, or the
  package-wide one without such a channel. Nil until the channel resolves.
  """
  @spec repository(state()) :: basis() | nil
  def repository(%{repository_channel: nil, repository: basis}), do: basis

  def repository(%{repository_channel: channel, resolved: resolved}) do
    with %{basis: basis} <- Map.get(resolved, channel.id), do: basis
  end

  @doc "The `Varsel.Cases.Derivation.Emit` options `basis` gives."
  @spec emit_opts(basis()) :: keyword()
  def emit_opts(basis) do
    [
      intro_shas: basis.intro_shas,
      fix_shas: basis.fix_shas,
      descendants: basis.descendants,
      boundaries: basis.boundaries,
      default_status: basis.default_status,
      fixed_ranges: basis.fixed_ranges
    ]
  end

  @doc """
  Renders `basis` into the per-channel result, in `channel`'s vocabulary.
  `emit_opts` adds `Varsel.Cases.Derivation.Emit` options, such as
  `:otp_application`.
  """
  @spec render(PackageChannel.t(), basis(), keyword()) :: map()
  def render(channel, basis, emit_opts \\ []) do
    opts = emit_opts(basis) ++ emit_opts

    channel
    |> Emit.channel(basis.ranges, opts)
    |> Map.put("github_ranges", Emit.github(channel, basis.ranges, opts))
    |> Map.put("default_status", to_string(basis.default_status))
    |> Map.put("pending", basis.pending)
    |> Map.put("unreleased_intros", basis.unreleased_intros)
  end
end
