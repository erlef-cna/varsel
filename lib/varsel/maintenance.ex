# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Maintenance do
  @moduledoc """
  The maintenance mode of the deployment, set by the `MAINTENANCE_MODE`
  environment variable.

    * `false` — normal operation. An unset or empty variable means this.
    * `:online` — the public pages work, and nobody signs in: every request
      is anonymous, and sign-in, the API and MCP refuse. Background jobs do
      not run.
    * `:offline` — the application opens no database connection, and every
      request gets a maintenance error.
  """

  @type mode() :: false | :online | :offline

  @doc "The mode the deployment runs in."
  @spec mode() :: mode()
  def mode, do: Application.get_env(:varsel, :maintenance_mode, false)

  @doc "What the site tells its visitors in a maintenance mode."
  @spec message(:online | :offline) :: String.t()
  def message(:online) do
    "The EEF CNA is under maintenance. Signing in is unavailable until it ends. Published CVE records stay available."
  end

  def message(:offline) do
    "The EEF CNA is down for maintenance. Please try again later."
  end
end
