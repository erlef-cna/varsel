# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Resolver.RepoTags do
  @moduledoc """
  Versions a distributed channel from the repository's release tags: the ranges
  the repository channel's boundary commits give through
  `Varsel.Cases.Reachability`, in the channel's version type.
  """

  @behaviour Varsel.Cases.Derivation.Resolver

  alias Varsel.Cases.Derivation.Resolver

  @impl Resolver
  def applies?(channel, _state), do: channel.kind != :service

  @impl Resolver
  def ready?(_channel, state), do: Resolver.repository(state) != nil

  @impl Resolver
  def resolve(channel, state) do
    basis = Resolver.repository(state)
    %{result: Resolver.render(channel, basis), basis: basis}
  end
end
