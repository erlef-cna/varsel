# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.Notifiers.DisconnectSockets do
  @moduledoc """
  Closes open sockets when the authority behind them is withdrawn: an API key
  deleted, an OAuth refresh-token chain revoked, a role changed, an account
  deleted.

  Sockets resolve their actor once and keep it, so the change has to be pushed
  to the connection (`VarselWeb.SocketDisconnect`).

  A role change also closes the LiveView socket of each session the user
  holds. The LiveViews mount again with the user as it is then. An account
  deletion revokes the user's tokens, and that revocation closes them.
  """

  use Ash.Notifier

  alias Ash.Notifier.Notification
  alias Varsel.Accounts
  alias Varsel.Accounts.Token.LiveSocketId
  alias VarselWeb.SocketDisconnect

  @impl Ash.Notifier
  def notify(%Notification{resource: Varsel.Accounts.ApiKey, data: api_key}) do
    SocketDisconnect.broadcast(SocketDisconnect.api_key_topic(api_key.id))

    :ok
  end

  # A revocation sends one notification for each row of the chain.
  def notify(%Notification{resource: Varsel.Accounts.OauthRefreshToken, action: %{name: :revoke}, data: refresh_token}) do
    SocketDisconnect.broadcast(SocketDisconnect.oauth_chain_topic(refresh_token.chain_id))

    :ok
  end

  def notify(%Notification{resource: Varsel.Accounts.User, data: user} = notification) do
    cond do
      role_changed?(notification) ->
        SocketDisconnect.broadcast(SocketDisconnect.user_topic(user.id))
        disconnect_sessions(user)

      notification.action.type == :destroy ->
        SocketDisconnect.broadcast(SocketDisconnect.user_topic(user.id))

      true ->
        :ok
    end

    :ok
  end

  def notify(_other), do: :ok

  # A LiveView socket is named after the session token that opened it, so the
  # user's sessions are what lead to their LiveViews.
  defp disconnect_sessions(user) do
    user
    |> AshAuthentication.user_to_subject()
    |> Accounts.list_sessions!(context: %{private: %{ash_authentication?: true}})
    |> Enum.each(&SocketDisconnect.broadcast(LiveSocketId.template(%{jti: &1.jti})))
  end

  # The role is the authority a socket resolved at connect, so a change to it
  # is what has to reach the connection.
  defp role_changed?(%Notification{action: %{type: :update}, changeset: changeset}) do
    Ash.Changeset.changing_attribute?(changeset, :role)
  end

  defp role_changed?(_other), do: false
end
