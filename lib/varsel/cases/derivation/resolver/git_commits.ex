# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Resolver.GitCommits do
  @moduledoc """
  Versions a channel that publishes commit SHAs. The repository channel
  resolves from the package-wide boundary commits, placed in the repository's
  tags. Every other such channel publishes the repository channel's commits.
  """

  @behaviour Varsel.Cases.Derivation.Resolver

  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.Derivation.Repository
  alias Varsel.Cases.Derivation.Resolver

  @impl Resolver
  def applies?(channel, _state), do: Emit.version_type(channel) == :git

  @impl Resolver
  def ready?(channel, state), do: repository?(channel, state) or Resolver.repository(state) != nil

  @impl Resolver
  def resolve(channel, state) do
    if repository?(channel, state) do
      basis = Repository.basis(state.package, state.events)
      %{result: Resolver.render(channel, basis), basis: basis}
    else
      %{result: Resolver.render(channel, Resolver.repository(state)), basis: nil}
    end
  end

  defp repository?(%{id: id}, state), do: match?(%{id: ^id}, state.repository_channel)
end
