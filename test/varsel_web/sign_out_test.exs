# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SignOutTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest
  import Varsel.Fixtures

  alias AshAuthentication.Phoenix.Controller, as: AuthPhoenixController
  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Phoenix.Socket.Broadcast

  defp purpose(jti) do
    case Varsel.Repo.query!("SELECT purpose FROM tokens WHERE jti = $1", [jti]) do
      %{rows: [[purpose]]} -> purpose
      %{rows: []} -> nil
    end
  end

  # Clearing the cookie only makes the browser forget the token. Left valid, it
  # would keep authenticating anyone holding a copy, and keep showing up as a
  # live session on the account page.
  test "revokes the token, not just the cookie", %{conn: conn} do
    user = register_user("alice")
    {:ok, _token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})
    jti = claims["jti"]

    assert purpose(jti) == "user"

    conn =
      conn
      |> init_test_session(%{"current_session_jti" => jti})
      |> AuthPlug.store_in_session(user)
      |> delete(~p"/sign-out")

    assert redirected_to(conn) == "/"
    assert purpose(jti) == "revocation"
  end

  test "signing out without a recorded session still clears it", %{conn: conn} do
    user = register_user("alice")

    conn =
      conn |> init_test_session(%{}) |> AuthPlug.store_in_session(user) |> delete(~p"/sign-out")

    assert redirected_to(conn) == "/"
    assert get_session(conn, "user") == nil
  end

  test "an anonymous sign-out is harmless", %{conn: conn} do
    conn = conn |> init_test_session(%{}) |> delete(~p"/sign-out")

    assert redirected_to(conn) == "/"
  end

  # Revoking stops the token authenticating afresh, which a LiveView only does
  # when it remounts — until then it keeps acting as the actor it mounted with.
  # The disconnect broadcast is what closes that window.
  describe "live socket disconnect" do
    test "revoking a session broadcasts a disconnect to its socket", %{conn: conn} do
      user = register_user("alice")
      {:ok, _token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})
      jti = claims["jti"]

      VarselWeb.Endpoint.subscribe("users_sessions:#{jti}")

      conn
      |> init_test_session(%{"current_session_jti" => jti})
      |> AuthPlug.store_in_session(user)
      |> delete(~p"/sign-out")

      assert_receive %Broadcast{
        event: "disconnect",
        topic: "users_sessions:" <> ^jti
      }
    end

    test "signing in records the socket id the broadcast targets", %{conn: conn} do
      user = register_user("alice")
      {:ok, token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})

      conn =
        conn
        |> Phoenix.ConnTest.bypass_through(VarselWeb.Router, :browser)
        |> get("/")
        |> AuthPhoenixController.set_live_socket_id(token)

      assert get_session(conn, :live_socket_id) == "users_sessions:#{claims["jti"]}"
    end

    test "a role change disconnects the user's LiveViews, which mount again with the new role", %{
      conn: conn
    } do
      admin = register_user("sign_out_admin", :poc)
      user = register_user("sign_out_demoted", :poc)
      {:ok, _token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})
      {:ok, _token, other_claims} = AshAuthentication.Jwt.token_for_user(user, %{})
      {:ok, _token, admin_claims} = AshAuthentication.Jwt.token_for_user(admin, %{})

      conn = conn |> init_test_session(%{}) |> AuthPlug.store_in_session(user)

      live_socket_id = "users_sessions:#{claims["jti"]}"
      other_socket_id = "users_sessions:#{other_claims["jti"]}"
      admin_socket_id = "users_sessions:#{admin_claims["jti"]}"

      for topic <- [live_socket_id, other_socket_id, admin_socket_id] do
        VarselWeb.Endpoint.subscribe(topic)
      end

      {:ok, lv, _html} = live(conn, ~p"/cases")
      assert has_element?(lv, ~s(a[href="/predisclosure-lists"]))

      Varsel.Accounts.set_user_role!(user, :supporter, actor: admin)

      assert_receive %Broadcast{event: "disconnect", topic: ^live_socket_id}
      assert_receive %Broadcast{event: "disconnect", topic: ^other_socket_id}
      refute_received %Broadcast{event: "disconnect", topic: ^admin_socket_id}

      {:ok, lv, _html} = live(conn, ~p"/cases")
      refute has_element?(lv, ~s(a[href="/predisclosure-lists"]))
    end

    test "an update that keeps the role leaves the user's LiveViews open" do
      user = register_user("sign_out_renamed", :poc)
      {:ok, _token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})

      VarselWeb.Endpoint.subscribe("users_sessions:#{claims["jti"]}")

      Ash.update!(user, %{name: "Renamed"}, action: :update, actor: user)

      refute_received %Broadcast{event: "disconnect"}
    end

    test "deleting an account disconnects its sockets", %{conn: _conn} do
      user = register_user("alice")
      {:ok, _token, claims} = AshAuthentication.Jwt.token_for_user(user, %{})
      jti = claims["jti"]

      VarselWeb.Endpoint.subscribe("users_sessions:#{jti}")

      Ash.destroy!(user, actor: user)

      assert_receive %Broadcast{
        event: "disconnect",
        topic: "users_sessions:" <> ^jti
      }
    end
  end
end
