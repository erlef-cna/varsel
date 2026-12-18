# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Plugs.MaintenanceTest do
  use ExUnit.Case, async: true

  import Plug.Test

  alias Varsel.Accounts.User
  alias VarselWeb.Plugs.Maintenance

  # The root layout reads the nonce the endpoint's CSP plug assigns.
  defp request(accept) do
    :get
    |> conn("/")
    |> Plug.Conn.put_req_header("accept", accept)
    |> Plug.Conn.assign(:script_src_nonce, "nonce")
  end

  defp run(conn, place, mode), do: Maintenance.call(conn, Maintenance.init({place, mode}))

  describe "offline" do
    test "a browser gets the maintenance page" do
      conn = "text/html" |> request() |> run(:offline, :offline)

      assert conn.halted
      assert conn.status == 503

      message =
        conn.resp_body
        |> LazyHTML.from_document()
        |> LazyHTML.query("#maintenance-message")
        |> LazyHTML.text()

      assert String.trim(message) == Varsel.Maintenance.message(:offline)
    end

    test "anything else gets a JSON error" do
      conn = "application/json" |> request() |> run(:offline, :offline)

      assert conn.status == 503
      assert %{"errors" => [%{"message" => message}]} = JSON.decode!(conn.resp_body)
      assert message == Varsel.Maintenance.message(:offline)
    end

    test "the online refusals and normal operation pass the request on" do
      for {place, mode} <- [offline: :online, offline: false, refuse: :offline] do
        refute ("text/html" |> request() |> run(place, mode)).halted
      end
    end
  end

  describe "online" do
    test "sign-in, the API and MCP are refused" do
      conn = "application/json" |> request() |> run(:refuse, :online)

      assert conn.status == 503
      assert %{"errors" => [%{"message" => message}]} = JSON.decode!(conn.resp_body)
      assert message == Varsel.Maintenance.message(:online)
    end

    test "a browser request goes on without its user or actor" do
      conn =
        "text/html"
        |> request()
        |> Plug.Conn.assign(:current_user, %User{})
        |> Ash.PlugHelpers.set_actor(%User{})
        |> run(:anonymous, :online)

      refute conn.halted
      assert conn.assigns.current_user == nil
      assert Ash.PlugHelpers.get_actor(conn) == nil
    end
  end

  test "normal operation refuses nothing and keeps the user" do
    user = %User{}

    conn =
      "text/html"
      |> request()
      |> Plug.Conn.assign(:current_user, user)
      |> run(:refuse, false)
      |> run(:anonymous, false)

    refute conn.halted
    assert conn.assigns.current_user == user
  end
end
