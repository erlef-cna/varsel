# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.OauthRegisterTest do
  use VarselWeb.ConnCase, async: true

  defp register(conn, metadata) do
    conn
    |> put_req_header("content-type", "application/json")
    |> post("/oauth/register", JSON.encode!(metadata))
  end

  test "a client within the limits is registered", %{conn: conn} do
    conn =
      register(conn, %{
        "client_name" => String.duplicate("a", 200),
        "redirect_uris" => ["https://client.example/callback"]
      })

    assert %{"client_id" => _client_id} = json_response(conn, 201)
  end

  test "a client name longer than 200 characters is refused", %{conn: conn} do
    conn =
      register(conn, %{
        "client_name" => String.duplicate("a", 201),
        "redirect_uris" => ["https://client.example/callback"]
      })

    assert %{"error" => "invalid_client_metadata"} = json_response(conn, 400)
  end

  test "more than 10 redirect URIs are refused", %{conn: conn} do
    conn =
      register(conn, %{
        "client_name" => "Client",
        "redirect_uris" => for(index <- 1..11, do: "https://client.example/callback/#{index}")
      })

    assert %{"error" => "invalid_client_metadata"} = json_response(conn, 400)
  end
end
