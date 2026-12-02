# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.OauthRevocationTest do
  use VarselWeb.ConnCase, async: true

  alias AshAuthentication.Oauth2Server.Jwt
  alias AshAuthentication.Oauth2Server.Token
  alias Phoenix.Socket.Broadcast
  alias Varsel.Accounts
  alias Varsel.Fixtures
  alias Varsel.Test.OauthFlow
  alias VarselWeb.GraphqlSocket

  setup do
    %{
      user: Fixtures.register_user("oauth_revocation_user"),
      other: Fixtures.register_user("oauth_revocation_other"),
      client: OauthFlow.register_client("Agent", "https://agent.example/callback"),
      second: OauthFlow.register_client("Second agent", "https://second.example/callback")
    }
  end

  defp gql(conn, access_token) do
    conn
    |> put_req_header("authorization", "Bearer " <> access_token)
    |> post("/gql", %{"query" => "{ __typename }"})
  end

  defp mcp(conn, access_token) do
    conn
    |> put_req_header("authorization", "Bearer " <> access_token)
    |> put_req_header("content-type", "application/json")
    |> put_req_header("accept", "application/json")
    |> post("/mcp", Jason.encode!(%{jsonrpc: "2.0", id: 1, method: "tools/list", params: %{}}))
  end

  defp connect(access_token) do
    GraphqlSocket.connect(%{"token" => access_token}, %Phoenix.Socket{}, %{})
  end

  defp revoke_access!(client, user) do
    [authorized] =
      Enum.filter(Accounts.list_authorized_oauth_clients!(actor: user), &(&1.id == client.id))

    Accounts.revoke_oauth_client_access!(authorized, actor: user)
  end

  describe "revoking a client under Connected applications" do
    test "cuts its access token on /gql", %{conn: conn, user: user, client: client} do
      %{access_token: access_token} = OauthFlow.authorize(user, client, :gql)
      assert conn |> gql(access_token) |> json_response(200)

      revoke_access!(client, user)

      refused = gql(conn, access_token)
      assert response(refused, 401) == ""
      assert [challenge] = get_resp_header(refused, "www-authenticate")

      # The challenge of a token that does not verify.
      assert [^challenge] =
               conn |> gql("not-a-valid-token") |> get_resp_header("www-authenticate")
    end

    test "cuts its access token on /mcp", %{conn: conn, user: user, client: client} do
      %{access_token: access_token} = OauthFlow.authorize(user, client, :mcp)
      assert conn |> mcp(access_token) |> response(200)

      revoke_access!(client, user)

      refused = mcp(conn, access_token)
      assert response(refused, 401) == ""

      assert [challenge] = get_resp_header(refused, "www-authenticate")

      assert [^challenge] =
               conn |> mcp("not-a-valid-token") |> get_resp_header("www-authenticate")
    end

    test "refuses its access token at the GraphQL socket", %{user: user, client: client} do
      %{access_token: access_token} = OauthFlow.authorize(user, client, :gql)
      assert {:ok, _socket} = connect(access_token)

      revoke_access!(client, user)

      assert connect(access_token) == :error
    end

    test "cuts the access token of a rotated chain", %{conn: conn, user: user, client: client} do
      %{refresh_token: refresh_token} = OauthFlow.authorize(user, client, :gql)
      {:ok, %{access_token: access_token}} = OauthFlow.refresh(client, refresh_token)
      assert conn |> gql(access_token) |> json_response(200)

      revoke_access!(client, user)

      assert conn |> gql(access_token) |> response(401)
    end

    test "leaves another user's token of the same client", %{
      conn: conn,
      user: user,
      other: other,
      client: client
    } do
      OauthFlow.authorize(user, client, :gql)
      %{access_token: kept} = OauthFlow.authorize(other, client, :gql)

      revoke_access!(client, user)

      assert conn |> gql(kept) |> json_response(200)
    end

    test "leaves the same user's token of another client", %{
      conn: conn,
      user: user,
      client: client,
      second: second
    } do
      OauthFlow.authorize(user, client, :gql)
      %{access_token: kept} = OauthFlow.authorize(user, second, :gql)

      revoke_access!(client, user)

      assert conn |> gql(kept) |> json_response(200)
    end

    test "closes the GraphQL sockets its tokens opened", %{user: user, client: client} do
      %{access_token: access_token} = OauthFlow.authorize(user, client, :gql)
      assert {:ok, socket} = connect(access_token)
      VarselWeb.Endpoint.subscribe(GraphqlSocket.id(socket))

      revoke_access!(client, user)

      assert_receive %Broadcast{event: "disconnect"}
    end
  end

  describe "a revocation by the OAuth server" do
    test "at the revocation endpoint cuts the access token and closes the socket", %{
      conn: conn,
      user: user,
      client: client
    } do
      %{access_token: access_token, refresh_token: refresh_token} =
        OauthFlow.authorize(user, client, :gql)

      assert {:ok, socket} = connect(access_token)
      VarselWeb.Endpoint.subscribe(GraphqlSocket.id(socket))

      assert :ok =
               Token.revoke(Varsel.Oauth2Server, %{
                 "token" => refresh_token,
                 "client_id" => client.id
               })

      assert conn |> gql(access_token) |> response(401)
      assert connect(access_token) == :error
      assert_receive %Broadcast{event: "disconnect"}
    end

    test "on refresh-token reuse cuts the access token and closes the socket", %{
      conn: conn,
      user: user,
      client: client
    } do
      %{refresh_token: first} = OauthFlow.authorize(user, client, :gql)
      {:ok, %{access_token: access_token}} = OauthFlow.refresh(client, first)

      assert {:ok, socket} = connect(access_token)
      VarselWeb.Endpoint.subscribe(GraphqlSocket.id(socket))

      assert {:error, :reuse} = OauthFlow.refresh(client, first)

      assert conn |> gql(access_token) |> response(401)
      assert connect(access_token) == :error
      assert_receive %Broadcast{event: "disconnect"}
    end
  end

  describe "an access token that names no chain of its user" do
    defp mint(user, claims) do
      {:ok, token, _claims} =
        Jwt.mint(
          Varsel.Oauth2Server,
          [
            sub: user.id,
            client_id: "test-client",
            scope: "gql",
            audience: Varsel.Oauth2Server.resource_url(:gql)
          ] ++ claims
        )

      token
    end

    test "is accepted without a chain_id claim", %{conn: conn, user: user} do
      token = mint(user, [])

      assert conn |> gql(token) |> json_response(200)
      assert {:ok, socket} = connect(token)
      assert GraphqlSocket.id(socket) == nil
    end

    test "is refused with the chain of another user", %{
      conn: conn,
      user: user,
      other: other,
      client: client
    } do
      %{access_token: others_token} = OauthFlow.authorize(other, client, :gql)

      {:ok, %{"chain_id" => chain_id}} =
        Jwt.verify(Varsel.Oauth2Server, others_token, resource: :gql)

      token = mint(user, chain_id: chain_id)

      assert conn |> gql(token) |> response(401)
      assert connect(token) == :error
    end

    test "is refused with a chain that does not exist", %{conn: conn, user: user} do
      token = mint(user, chain_id: Ash.UUIDv7.generate())

      assert conn |> gql(token) |> response(401)
      assert connect(token) == :error
    end
  end
end
