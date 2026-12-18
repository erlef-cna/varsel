# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SystemMessagesAssign do
  @moduledoc """
  Assigns `:system_messages`, the system messages that show now, for
  `VarselWeb.Layouts.app/1`. It is a plug in the `:browser` pipeline and an
  `on_mount` hook in the live sessions.

  A LiveView's first render runs on the conn, so the hook takes the plug's
  messages there and reads them again only when the socket connects.
  """

  @behaviour Plug

  import Phoenix.Component, only: [assign_new: 3]

  @impl Plug
  def init(opts), do: opts

  @impl Plug
  def call(conn, _opts), do: Plug.Conn.assign(conn, :system_messages, current())

  def on_mount(:default, _params, _session, socket) do
    {:cont, assign_new(socket, :system_messages, &current/0)}
  end

  # A page with no messages is better than no page when the read fails.
  defp current do
    case Varsel.SystemMessages.list_current_system_messages() do
      {:ok, messages} -> messages
      {:error, _error} -> []
    end
  end
end
