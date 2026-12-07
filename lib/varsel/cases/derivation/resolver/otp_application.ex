# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.Resolver.OtpApplication do
  @moduledoc """
  Versions a `pkg:otp/<app>` channel of the Erlang/OTP distribution in the
  application's own versions, translated from the
  `pkg:software-id/erlang.org/otp` release channel's ranges through
  `Varsel.Cases.Derivation.OtpVersionsTable`.

  It applies only next to that release channel: `otp_versions.table` lists the
  releases of erlang/otp, and an OTP application published anywhere else
  versions on its own.
  """

  @behaviour Varsel.Cases.Derivation.Resolver

  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.Derivation.Resolver

  @impl Resolver
  def applies?(%{purl_type: "otp", name: app} = channel, state) when is_binary(app) do
    Emit.version_type(channel) == :otp and release_channel(state) != nil
  end

  def applies?(_channel, _state), do: false

  @impl Resolver
  def ready?(_channel, state), do: match?(%{basis: %{}}, release_basis(state))

  @impl Resolver
  def resolve(channel, state) do
    %{basis: basis} = release_basis(state)
    %{result: Resolver.render(channel, basis, otp_application: channel.name), basis: nil}
  end

  defp release_basis(state), do: Map.get(state.resolved, release_channel(state).id)

  defp release_channel(state), do: Enum.find(state.package.channels, &release_channel?/1)

  defp release_channel?(%{purl_type: "software-id", namespace: "erlang.org", name: "otp"}), do: true

  defp release_channel?(_channel), do: false
end
