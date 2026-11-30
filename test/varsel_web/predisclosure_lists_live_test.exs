# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.PredisclosureListsLiveTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  alias Ash.Error.Forbidden
  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Cases
  alias Varsel.Fixtures
  alias Varsel.Predisclosure

  require Ash.Query

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  defp shared_notifications(user) do
    Varsel.Notifications.Notification
    |> Ash.Query.filter(user_id == ^user.id and kind == :case_shared)
    |> Ash.read!(authorize?: false)
  end

  setup do
    %{
      poc: Fixtures.register_user("lists_live_poc", :poc),
      subscriber: Fixtures.register_user("lists_live_subscriber"),
      supporter: Fixtures.register_user("lists_live_supporter", :supporter)
    }
  end

  describe "the lists pages" do
    test "a POC creates a list and lands on it", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists")

      assert has_element?(lv, "nav a[href='/predisclosure-lists']")

      {:error, {:live_redirect, %{to: to}}} =
        lv
        |> form("#create-list-form", %{"form" => %{"name" => "Distributors"}})
        |> render_submit()

      [list] = Predisclosure.list_predisclosure_lists!(actor: poc)
      assert to == "/predisclosure-lists/#{list.id}"
    end

    test "a POC renames a list and manages its subscribers", %{
      conn: conn,
      poc: poc,
      subscriber: subscriber
    } do
      list = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists/#{list.id}")

      lv
      |> form("#rename-list-form", %{"form" => %{"name" => "Linux distributions"}})
      |> render_submit()

      assert Predisclosure.get_predisclosure_list!(list.id, actor: poc).name ==
               "Linux distributions"

      lv |> element("#add-subscriber") |> render_click()

      lv
      |> form("#subscriber-picker-form", %{"query" => "lists_live_subscriber"})
      |> render_change()

      lv
      |> form("#subscriber-picker-form", %{
        "query" => "lists_live_subscriber",
        "user_id" => subscriber.id
      })
      |> render_submit()

      assert has_element?(lv, "#list-subscribers li", "lists_live_subscriber")

      [row] = list |> Ash.load!(:subscribers, actor: poc) |> Map.fetch!(:subscribers)
      lv |> element("#subscriber-#{row.id} button", "Remove") |> render_click()

      refute has_element?(lv, "#subscriber-#{row.id}")
    end

    test "a POC creates a selector list with patterns and limits, and changes them", %{
      conn: conn,
      poc: poc
    } do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists")

      lv |> form("#create-list-form", %{"form" => %{"kind" => "selector"}}) |> render_change()
      assert has_element?(lv, "#create-list-form textarea[name='form[purl_patterns_text]']")

      {:error, {:live_redirect, %{to: to}}} =
        lv
        |> form("#create-list-form", %{
          "form" => %{
            "name" => "Acme users",
            "kind" => "selector",
            "purl_patterns_text" => "pkg:hex/acme*\n\n  pkg:hex/other  ",
            "repo_url_patterns_text" => "",
            "max_tlp" => "amber",
            "max_lead_days" => "14"
          }
        })
        |> render_submit()

      [list] = Predisclosure.list_predisclosure_lists!(actor: poc)
      assert to == "/predisclosure-lists/#{list.id}"
      assert list.kind == :selector
      assert list.purl_patterns == ["pkg:hex/acme*", "pkg:hex/other"]
      assert list.max_tlp == :amber
      assert %Duration{week: 2} = list.max_lead

      {:ok, lv, _html} = conn |> log_in(poc) |> live(to)

      lv
      |> form("#configure-list-form", %{
        "form" => %{
          "purl_patterns_text" => "pkg:hex/acme*",
          "repo_url_patterns_text" => "https://github.com/acme/*",
          "max_tlp" => "green",
          "max_lead_days" => ""
        }
      })
      |> render_submit()

      list = Predisclosure.get_predisclosure_list!(list.id, actor: poc)
      assert list.repo_url_patterns == ["https://github.com/acme/*"]
      assert list.max_lead == nil
      assert render(lv) =~ "Selectors saved."
    end

    test "saving the selectors keeps what was saved in the form", %{conn: conn, poc: poc} do
      list =
        Predisclosure.create_predisclosure_list!(
          "Acme",
          %{kind: :selector, purl_patterns: ["pkg:hex/acme*"]},
          actor: poc
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists/#{list.id}")

      params = %{
        "purl_patterns_text" => "pkg:hex/acme*",
        "repo_url_patterns_text" => "",
        "max_tlp" => "green",
        "max_lead_days" => "1"
      }

      lv |> form("#configure-list-form", %{"form" => params}) |> render_change()
      lv |> form("#configure-list-form", %{"form" => params}) |> render_submit()

      assert %Duration{day: 1} =
               Predisclosure.get_predisclosure_list!(list.id, actor: poc).max_lead

      assert has_element?(lv, "#configure-list-form input[name='form[max_lead_days]'][value='1']")
    end

    test "a manual list has no selector settings", %{conn: conn, poc: poc} do
      list = Predisclosure.create_predisclosure_list!("Hand-picked", actor: poc)
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists/#{list.id}")

      refute has_element?(lv, "#configure-list-form")
    end

    test "a POC deletes a list", %{conn: conn, poc: poc} do
      list = Predisclosure.create_predisclosure_list!("Short-lived", actor: poc)
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/predisclosure-lists/#{list.id}")

      assert {:error, {:live_redirect, %{to: "/predisclosure-lists"}}} =
               lv |> element("#delete-list") |> render_click()

      assert [] = Predisclosure.list_predisclosure_lists!(actor: poc)
    end

    test "nobody else gets the nav link or the pages", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      list = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      conn = log_in(conn, supporter)

      {:ok, lv, _html} = live(conn, ~p"/cases")
      refute has_element?(lv, "nav a[href='/predisclosure-lists']")

      assert_raise Forbidden, fn -> live(conn, ~p"/predisclosure-lists") end
      assert_raise Forbidden, fn -> live(conn, ~p"/predisclosure-lists/#{list.id}") end
    end
  end

  describe "the case workspace" do
    test "the workspace has no disclosure box; the Disclosure tab carries it", %{
      conn: conn,
      poc: poc
    } do
      list = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      case_record = Fixtures.open_case(poc)
      Cases.set_case_predisclosure_lists!(case_record, [list.id], actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute has_element?(lv, "#case-disclosure")
      refute has_element?(lv, "#case-lists")
      assert has_element?(lv, "a[href='/cases/#{case_record.id}/disclosure']", "Disclosure")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#case-disclosure", "TLP:RED")
      assert has_element?(lv, "#case-list-#{list.id}", "Distributors")
    end

    test "a subscriber sees the case but not the lists it is on", %{
      conn: conn,
      poc: poc,
      subscriber: subscriber
    } do
      list = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      Predisclosure.subscribe_to_predisclosure_list!(list.id, subscriber.id, actor: poc)
      case_record = Fixtures.open_case(poc, %{title: "Shared with distributors"})
      Cases.set_case_predisclosure_lists!(case_record, [list.id], actor: poc)

      Oban.drain_queue(queue: :default, with_recursion: true)
      assert [%{read_at: nil}] = shared_notifications(subscriber)

      {:ok, lv, _html} = conn |> log_in(subscriber) |> live(~p"/cases/#{case_record.id}")

      assert [%{read_at: %DateTime{}}] = shared_notifications(subscriber)
      refute has_element?(lv, "#case-lists")
      refute render(lv) =~ "Distributors"
      assert render(lv) =~ "Shared with distributors"

      {:ok, lv, _html} =
        conn |> log_in(subscriber) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#case-disclosure", "TLP:RED")
      refute has_element?(lv, "#case-lists")
      refute has_element?(lv, "#selector-lists")
      refute render(lv) =~ "Distributors"
    end
  end

  describe "the Disclosure tab" do
    test "a POC puts a case on several manual lists and takes it off again", %{
      conn: conn,
      poc: poc
    } do
      first = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      second = Predisclosure.create_predisclosure_list!("Vendors", actor: poc)
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#case-lists", "Not on any list.")

      lv |> element("#edit-lists") |> render_click()

      lv
      |> form("#case-lists-form", %{"list_ids" => ["", first.id, second.id]})
      |> render_submit()

      assert has_element?(lv, "#case-list-#{first.id}", "Distributors")
      assert has_element?(lv, "#case-list-#{second.id}", "Vendors")

      lv |> element("#edit-lists") |> render_click()
      lv |> form("#case-lists-form", %{"list_ids" => [""]}) |> render_submit()

      assert has_element?(lv, "#case-lists", "Not on any list.")
    end

    test "selector lists show only when a pattern matches, with what holds the case back", %{
      conn: conn,
      poc: poc
    } do
      manual = Predisclosure.create_predisclosure_list!("Hand-picked", actor: poc)

      selector = fn name, attrs ->
        Predisclosure.create_predisclosure_list!(
          name,
          Map.merge(%{kind: :selector, repo_url_patterns: ["https://github.com/acme/*"]}, attrs),
          actor: poc
        )
      end

      strict = selector.("Strict", %{})
      on_case = selector.("Joined", %{max_tlp: :red})
      waiting = selector.("Waiting", %{max_tlp: :red, max_lead: "P7D"})
      ready = selector.("Ready", %{max_tlp: :red})
      unrelated = selector.("Unrelated", %{repo_url_patterns: ["https://github.com/other/*"]})

      case_record = Fixtures.open_case(poc)
      Fixtures.add_affected_package(poc, case_record)

      Ash.Seed.seed!(Varsel.Predisclosure.ListMember, %{
        case_id: case_record.id,
        list_id: on_case.id
      })

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#selector-#{strict.id}", "is above TLP:GREEN")
      assert has_element?(lv, "#selector-#{strict.id}", "Held back")
      assert has_element?(lv, "#selector-#{strict.id}", "https://github.com/acme/acme_lib")
      assert has_element?(lv, "#selector-#{on_case.id}", "On the list")
      assert has_element?(lv, "#selector-#{waiting.id}", "No planned disclosure date")
      assert has_element?(lv, "#selector-#{waiting.id}", "Held back")
      assert has_element?(lv, "#selector-#{ready.id}", "Joins on the next sync")
      refute has_element?(lv, "#selector-#{unrelated.id}")

      lv |> element("#edit-lists") |> render_click()
      assert has_element?(lv, "#case-lists-form input[value='#{manual.id}']")
      refute has_element?(lv, "#case-lists-form input[value='#{on_case.id}']")
    end
  end
end
