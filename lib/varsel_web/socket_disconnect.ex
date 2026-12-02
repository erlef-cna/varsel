# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SocketDisconnect do
  @moduledoc """
  Topics for closing sockets whose authority has been withdrawn.

  A GraphQL socket subscribes to the credential that opened it and to its
  user. A LiveView socket is named after its session token
  (`Varsel.Accounts.Token.LiveSocketId`).
  `Varsel.Accounts.Notifiers.DisconnectSockets` broadcasts on all of them.
  """

  @doc """
  The topic naming a user, for role and account-deletion disconnects.
  """
  @spec user_topic(Ash.UUID.t()) :: String.t()
  def user_topic(user_id), do: "users:#{user_id}"

  @doc """
  The topic naming an API key, for revocation disconnects.
  """
  @spec api_key_topic(Ash.UUID.t()) :: String.t()
  def api_key_topic(api_key_id), do: "api_keys:#{api_key_id}"

  @doc """
  The topic naming an OAuth refresh-token chain, for revocation disconnects.
  An access token names its chain in the `chain_id` claim.
  """
  @spec oauth_chain_topic(String.t()) :: String.t()
  def oauth_chain_topic(chain_id), do: "oauth_chains:#{chain_id}"

  @doc """
  Closes every socket authenticated by `topic`.
  """
  @spec broadcast(String.t()) :: :ok
  def broadcast(topic) do
    VarselWeb.Endpoint.broadcast(topic, "disconnect", %{})
  end
end
