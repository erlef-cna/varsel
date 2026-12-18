# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SystemMessagesLiveTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  alias Ash.Error.Forbidden
  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Fixtures
  alias Varsel.SystemMessages

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  defp hours_from_now(hours), do: DateTime.shift(DateTime.utc_now(:second), hour: hours)

  defp message(poc, body, from, until) do
    SystemMessages.create_system_message!(
      %{
        body: body,
        kind: :warning,
        shown_during: %{lower: hours_from_now(from), upper: hours_from_now(until)}
      },
      actor: poc
    )
  end

  defp datetime_local(hours) do
    hours |> hours_from_now() |> DateTime.to_naive() |> NaiveDateTime.to_iso8601()
  end

  setup do
    %{
      poc: Fixtures.register_user("messages_live_poc", :poc),
      supporter: Fixtures.register_user("messages_live_supporter", :supporter)
    }
  end

  describe "the banner" do
    test "shows the open messages on live and controller pages, signed in or not", %{
      conn: conn,
      poc: poc
    } do
      open = message(poc, "Maintenance **tonight**", -1, 1)
      later = message(poc, "Coming later", 1, 2)

      {:ok, lv, _html} = live(conn, ~p"/cves")

      assert has_element?(
               lv,
               "#system-message-#{open.id}.system-message-warning strong",
               "tonight"
             )

      refute has_element?(lv, "#system-message-#{later.id}")

      document = conn |> get(~p"/") |> html_response(200) |> LazyHTML.from_document()

      assert [_message] =
               document |> LazyHTML.query("#system-message-#{open.id}") |> Enum.to_list()

      document =
        conn |> get(~p"/cves/CVE-1999-0001") |> html_response(404) |> LazyHTML.from_document()

      assert [_message] =
               document |> LazyHTML.query("#system-message-#{open.id}") |> Enum.to_list()

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      assert has_element?(lv, "#system-message-#{open.id} [data-system-message-toggle]")
    end

    test "renders nothing without open messages", %{conn: conn} do
      {:ok, lv, _html} = live(conn, ~p"/cves")
      refute has_element?(lv, "#system-messages")
    end
  end

  describe "the management page" do
    test "a POC writes a message and it shows", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/system-messages")

      assert has_element?(lv, "nav a[href='/system-messages']")

      lv
      |> form("#system-message-form", %{
        "form" => %{
          "body" => "Planned maintenance",
          "kind" => "alert",
          "shown_during" => %{"lower" => datetime_local(-1), "upper" => datetime_local(1)}
        }
      })
      |> render_submit()

      [message] = SystemMessages.list_system_messages!(actor: poc)
      assert %{body: "Planned maintenance", kind: :alert} = message

      assert lv
             |> render()
             |> LazyHTML.from_fragment()
             |> LazyHTML.query("#system-message-row-#{message.id}")
             |> Enum.any?()
    end

    test "a window that ends before it starts is refused", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/system-messages")

      html =
        lv
        |> form("#system-message-form", %{
          "form" => %{
            "body" => "Backwards",
            "shown_during" => %{"lower" => datetime_local(1), "upper" => datetime_local(-1)}
          }
        })
        |> render_submit()

      assert SystemMessages.list_system_messages!(actor: poc) == []

      assert html
             |> LazyHTML.from_fragment()
             |> LazyHTML.query("#system-message-form .text-error")
             |> Enum.any?()
    end

    test "a POC edits and deletes a message", %{conn: conn, poc: poc} do
      message = message(poc, "Maintenance tonight", 1, 2)
      conn = log_in(conn, poc)

      {:ok, lv, _html} = live(conn, ~p"/system-messages/#{message.id}")

      {:ok, lv, _html} =
        lv
        |> form("#system-message-form", %{"form" => %{"body" => "Maintenance tomorrow"}})
        |> render_submit()
        |> follow_redirect(conn, ~p"/system-messages")

      assert has_element?(lv, "#system-message-row-#{message.id}", "Maintenance tomorrow")

      lv
      |> element("#system-message-row-#{message.id} button", "Delete")
      |> render_click()

      refute lv
             |> render()
             |> LazyHTML.from_fragment()
             |> LazyHTML.query("#system-message-row-#{message.id}")
             |> Enum.any?()
    end

    test "nobody else reaches it", %{conn: conn, poc: poc, supporter: supporter} do
      message = message(poc, "Maintenance tonight", -1, 1)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cves")
      refute has_element?(lv, "nav a[href='/system-messages']")

      for conn <- [conn, log_in(conn, supporter)] do
        assert_raise Forbidden, fn -> live(conn, ~p"/system-messages") end
        assert_raise Forbidden, fn -> live(conn, ~p"/system-messages/#{message.id}") end
      end
    end
  end
end
