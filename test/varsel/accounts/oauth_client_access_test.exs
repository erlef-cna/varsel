# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.OauthClientAccessTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias AshAuthentication.Oauth2Server.Token
  alias Varsel.Accounts
  alias Varsel.Accounts.OauthAuthorizationCode
  alias Varsel.Accounts.OauthConsent
  alias Varsel.Accounts.OauthRefreshToken
  alias Varsel.Fixtures
  alias Varsel.Test.OauthFlow

  setup do
    %{
      user: Fixtures.register_user("oauth_access_user"),
      other: Fixtures.register_user("oauth_access_other"),
      poc: Fixtures.register_user("oauth_access_poc", :poc),
      client: OauthFlow.register_client("Agent", "https://agent.example/callback")
    }
  end

  describe "listing the clients that hold access" do
    test "a user sees the clients they authorized, with the consent and the live token", %{
      user: user,
      client: client
    } do
      OauthFlow.authorize(user, client, :mcp)

      assert [listed] = Accounts.list_authorized_oauth_clients!(actor: user)
      assert listed.id == client.id
      assert [%{scope: "mcp", granted_at: %DateTime{}}] = listed.consents
      assert [%{scope: "mcp", revoked_at: nil}] = listed.live_refresh_tokens
    end

    test "nobody else sees them, a POC included", %{
      user: user,
      other: other,
      poc: poc,
      client: client
    } do
      OauthFlow.authorize(user, client, :mcp)

      assert [] = Accounts.list_authorized_oauth_clients!(actor: other)
      assert [] = Accounts.list_authorized_oauth_clients!(actor: poc)
      assert {:error, %Forbidden{}} = Accounts.list_authorized_oauth_clients(actor: nil)
    end

    test "a user sees only their own consent and token on a client two users authorized", %{
      user: user,
      other: other,
      client: client
    } do
      OauthFlow.authorize(user, client, :mcp)
      OauthFlow.authorize(other, client, :gql)

      assert [%{consents: [%{scope: "mcp"}], live_refresh_tokens: [%{scope: "mcp"}]}] =
               Accounts.list_authorized_oauth_clients!(actor: user)
    end

    test "a client with a consent and no token left is still listed", %{
      user: user,
      client: client
    } do
      %{refresh_token: refresh_token} = OauthFlow.authorize(user, client, :mcp)
      assert {:ok, _revoked} = revoke_at_endpoint(client, refresh_token)

      assert [%{consents: [_consent], live_refresh_tokens: []}] =
               Accounts.list_authorized_oauth_clients!(actor: user)
    end

    test "a rotated refresh token is not a live one", %{user: user, client: client} do
      %{refresh_token: first} = OauthFlow.authorize(user, client, :mcp)
      {:ok, %{refresh_token: second}} = OauthFlow.refresh(client, first)
      {:ok, _tokens} = OauthFlow.refresh(client, second)

      assert [_first, _second, _third] = rows(OauthRefreshToken, user)

      assert [%{live_refresh_tokens: [%{rotated_at: nil, generation: 2}]}] =
               Accounts.list_authorized_oauth_clients!(actor: user)
    end

    test "a client left with only rotated tokens and no consent is not listed", %{
      user: user,
      client: client
    } do
      %{refresh_token: first} = OauthFlow.authorize(user, client, :mcp)
      {:ok, %{refresh_token: head}} = OauthFlow.refresh(client, first)
      assert {:ok, _revoked} = revoke_at_endpoint(client, head)

      assert [%{consents: [consent], live_refresh_tokens: []}] =
               Accounts.list_authorized_oauth_clients!(actor: user)

      Accounts.withdraw_oauth_consent!(consent, actor: user)

      assert [] = Accounts.list_authorized_oauth_clients!(actor: user)
    end
  end

  describe "revoking a client's access" do
    test "revokes the refresh tokens and deletes the consent and the pending codes", %{
      user: user,
      client: client
    } do
      %{refresh_token: rotated} = OauthFlow.authorize(user, client, :mcp)
      {:ok, %{refresh_token: refresh_token}} = OauthFlow.refresh(client, rotated)

      assert Accounts.can_revoke_oauth_client_access?(user, client)
      Accounts.revoke_oauth_client_access!(client, actor: user)

      assert {:error, _refused} = OauthFlow.refresh(client, refresh_token)
      assert [] = Accounts.list_authorized_oauth_clients!(actor: user)
      assert [] = rows(OauthConsent, user)
      assert [] = OauthAuthorizationCode |> rows(user) |> Enum.filter(&is_nil(&1.consumed_at))

      assert [%{revoked_at: %DateTime{}}, %{revoked_at: %DateTime{}}] =
               rows(OauthRefreshToken, user)
    end

    test "leaves another client alone", %{user: user, client: client} do
      second = OauthFlow.register_client("Second agent", "https://second.example/callback")
      OauthFlow.authorize(user, client, :mcp)
      %{refresh_token: kept} = OauthFlow.authorize(user, second, :gql)

      Accounts.revoke_oauth_client_access!(client, actor: user)

      assert [%{id: listed_id}] = Accounts.list_authorized_oauth_clients!(actor: user)
      assert listed_id == second.id
      assert {:ok, _tokens} = OauthFlow.refresh(second, kept)
    end

    test "leaves another user's access to the same client alone", %{
      user: user,
      other: other,
      client: client
    } do
      OauthFlow.authorize(user, client, :mcp)
      %{refresh_token: kept} = OauthFlow.authorize(other, client, :mcp)

      Accounts.revoke_oauth_client_access!(client, actor: user)

      assert [_listed] = Accounts.list_authorized_oauth_clients!(actor: other)
      assert {:ok, _tokens} = OauthFlow.refresh(client, kept)
    end

    test "nobody revokes what a client holds for somebody else", %{
      user: user,
      other: other,
      poc: poc,
      client: client
    } do
      %{refresh_token: refresh_token} = OauthFlow.authorize(user, client, :mcp)

      for actor <- [other, poc, nil] do
        refute Accounts.can_revoke_oauth_client_access?(actor, client)
        assert {:error, %Forbidden{}} = Accounts.revoke_oauth_client_access(client, actor: actor)
      end

      assert {:ok, _tokens} = OauthFlow.refresh(client, refresh_token)
    end
  end

  defp rows(resource, user) do
    resource |> Ash.read!(authorize?: false) |> Enum.filter(&(&1.user_id == user.id))
  end

  defp revoke_at_endpoint(client, refresh_token) do
    with :ok <-
           Token.revoke(Varsel.Oauth2Server, %{
             "token" => refresh_token,
             "client_id" => client.id
           }) do
      {:ok, :revoked}
    end
  end
end
