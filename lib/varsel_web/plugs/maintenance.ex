# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Plugs.Maintenance do
  @moduledoc """
  Applies `Varsel.Maintenance` to a request, in one of three places:

    * `:offline`, in the endpoint: in offline maintenance, every request gets
      a maintenance error.
    * `:refuse`, in the sign-in, API, MCP and OAuth pipelines: in online
      maintenance, the request gets a maintenance error.
    * `:anonymous`, in the browser and public JSON pipelines: in online
      maintenance, the request goes on without its signed-in user or API key.

  A browser gets the maintenance page, everything else a JSON error, both
  with status 503.
  """

  @behaviour Plug

  import Plug.Conn

  alias Varsel.Maintenance

  @impl Plug
  def init(place) when place in [:offline, :refuse, :anonymous], do: {place, nil}
  def init({place, mode}) when place in [:offline, :refuse, :anonymous], do: {place, mode}

  @impl Plug
  def call(conn, {place, mode}), do: apply_mode(conn, place, mode || Maintenance.mode())

  defp apply_mode(conn, :offline, :offline), do: refuse(conn, :offline)
  defp apply_mode(conn, :refuse, :online), do: refuse(conn, :online)

  defp apply_mode(conn, :anonymous, :online) do
    conn |> assign(:current_user, nil) |> Ash.PlugHelpers.set_actor(nil)
  end

  defp apply_mode(conn, _place, _mode), do: conn

  defp refuse(conn, mode) do
    if html?(conn) do
      conn
      |> Phoenix.Controller.put_format("html")
      |> Phoenix.Controller.put_root_layout(html: {VarselWeb.Layouts, :root})
      |> Phoenix.Controller.put_layout(false)
      |> Phoenix.Controller.put_view(html: VarselWeb.MaintenanceHTML)
      |> put_status(503)
      |> Phoenix.Controller.render(:page,
        page_title: "Maintenance",
        title: title(mode),
        message: Maintenance.message(mode)
      )
      |> halt()
    else
      conn
      |> put_status(503)
      |> Phoenix.Controller.json(%{errors: [%{message: Maintenance.message(mode)}]})
      |> halt()
    end
  end

  defp title(:online), do: "Under maintenance"
  defp title(:offline), do: "Down for maintenance"

  defp html?(conn) do
    conn |> get_req_header("accept") |> Enum.any?(&String.contains?(&1, "text/html"))
  end
end
