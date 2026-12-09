# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Resolver.ServiceDates do
  @moduledoc """
  Versions a service deployed from the package's repository by date: each
  introducing commit of the repository channel is affected from its commit
  date until the date of the first fix that closes it.

  The dates are committer dates in UTC. A service runs one deployment line, so
  the earliest closing fix ends the span.
  """

  @behaviour Varsel.Cases.Derivation.Resolver

  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.Derivation.GitBackend
  alias Varsel.Cases.Derivation.GitFailure
  alias Varsel.Cases.Derivation.Resolver
  alias Varsel.Cases.Reachability

  @impl Resolver
  def applies?(channel, state), do: channel.kind == :service and state.package.repo_url != nil

  @impl Resolver
  def ready?(_channel, state), do: Resolver.repository(state) != nil

  @impl Resolver
  def resolve(_channel, state) do
    %{intro_shas: intros, fix_shas: fixes, descendants: descendants} = Resolver.repository(state)

    {versions, issues} =
      cond do
        intros == [] ->
          {[], ["service channels need an introducing commit or channel-scoped version events"]}

        state.package.repo_unreachable ->
          {[], ["repository is unreachable, so its commits cannot be dated"]}

        true ->
          dated_versions(state.package.repo_url, intros, fixes, descendants)
      end

    %{
      result: %{
        "versions" => versions,
        "github_ranges" => Emit.github_from_versions(versions),
        "default_status" => "unaffected",
        "pending" => [],
        "unreleased_intros" => [],
        "issues" => issues
      },
      basis: nil
    }
  end

  defp dated_versions(repo_url, intros, fixes, descendants) do
    with {:ok, dates} <- commit_dates(repo_url, Enum.uniq(intros ++ fixes)) do
      {Enum.map(intros, &entry(&1, Reachability.closing(descendants, &1, fixes), dates)), []}
    end
  end

  defp entry(intro, closing, dates) do
    %{
      "version" => Date.to_iso8601(dates[intro]),
      "lessThan" => closing |> Enum.map(&dates[&1]) |> Enum.min(Date, fn -> nil end) |> less_than(),
      "status" => "affected",
      "versionType" => "date"
    }
  end

  defp less_than(nil), do: "*"
  defp less_than(date), do: Date.to_iso8601(date)

  defp commit_dates(repo_url, shas) do
    Enum.reduce_while(shas, {:ok, %{}}, fn sha, {:ok, dates} ->
      case GitBackend.commit_date(repo_url, sha) do
        {:ok, committed_at} ->
          {:cont, {:ok, Map.put(dates, sha, DateTime.to_date(committed_at))}}

        {:error, reason} ->
          {:halt, {[], ["cannot date commit #{sha}: #{GitFailure.message(reason)}"]}}
      end
    end)
  end
end
