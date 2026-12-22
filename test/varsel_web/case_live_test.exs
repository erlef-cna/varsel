# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseLiveTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Cases
  alias Varsel.Cases.AffectedPackage.Preset
  alias Varsel.Cases.Case
  alias Varsel.Cases.Case.Tlp
  alias Varsel.Fixtures
  alias Varsel.HexPm
  alias Varsel.Notifications
  alias Varsel.Test.GitHubAdvisoryFixtures
  alias Varsel.Test.GitHubApi
  alias Varsel.Test.GitHubApp
  alias VarselWeb.HexServiceTokenFixture

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  # The pager states its page through the value of its jump-to-page input,
  # not as prose, so which page is showing has to be read off the input.
  defp unassign_everyone(case_record, actor) do
    case_record
    |> Ash.load!([:assignments], actor: actor)
    |> Map.fetch!(:assignments)
    |> Enum.each(&Cases.unassign_case_user!(&1, actor: actor))

    case_record
  end

  defp page_input_value(html) do
    [[_match, value]] = Regex.scan(~r/<input[^>]*name="page"[^>]*value="([^"]*)"/, html)
    value
  end

  setup %{conn: conn} do
    poc = Fixtures.register_user("case_live_poc", :poc)
    supporter = Fixtures.register_user("case_live_supporter", :supporter)

    %{conn: conn, poc: poc, supporter: supporter}
  end

  describe "case list" do
    test "requires login", %{conn: conn} do
      assert_raise Ash.Error.Forbidden, fn -> live(conn, ~p"/cases") end
    end

    test "pipeline is the default face and shows a column per active state", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.open_case(poc, %{title: "Draft case"})

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")

      assert html =~ "Draft case"

      for state <- ~w(submitted triage draft review approved) do
        assert has_element?(lv, "#lane-#{state}")
      end

      # The band tabs, not a stat-tile filter row.
      assert html =~ "Pipeline"
      assert html =~ "Archive"
    end

    test "the publishing column shows only while a case is publishing", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "Draft case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      refute has_element?(lv, "#lane-publishing")

      Ash.Seed.seed!(Case, %{title: "Going out", state: :publishing})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      assert has_element?(lv, "#lane-publishing", "Publishing")
      assert has_element?(lv, "[data-column=publishing]", "Going out")
    end

    test "a POC opens a case through the band's menu", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "Existing case"})

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")
      assert html =~ "Existing case"
      # The band holds only search + the "Open case" button at rest; the menu
      # and its dialogs are revealed on demand.
      refute has_element?(lv, "#open-case-form")

      html = lv |> element("button", "Open case") |> render_click()
      assert html =~ "Blank case"
      assert html =~ "From a GitHub advisory"

      # Escape closes the menu without opening a dialog.
      lv
      |> element("ul[phx-window-keydown=close_open_case]")
      |> render_keydown(%{"key" => "escape"})

      refute has_element?(lv, "#open-case-form")

      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=blank]") |> render_click()
      assert has_element?(lv, "#open-case-form")

      lv
      |> form("#open-case-form", %{"form" => %{"title" => "Fresh case"}})
      |> render_submit()

      assert {path, _flash} = assert_redirect(lv)
      assert path =~ ~r{^/cases/}
    end

    test "escape closes the blank-case dialog without opening anything", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=blank]") |> render_click()

      lv
      |> element("#open-case-blank[phx-window-keydown=close_open_case_dialog]")
      |> render_keydown(%{"key" => "escape"})

      refute has_element?(lv, "#open-case-form")
      assert Cases.list_cases!(actor: poc) == []
    end

    test "the menu also opens a case from a GitHub advisory", %{conn: conn, poc: poc} do
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      GitHubApp.seed_installation(%{id: 7, account: "acme", repository_selection: :selected},
        repositories: ["acme/acme_lib"],
        token: "ghs_acme_lib"
      )

      GitHubApp.seed_user_installations(poc, [7])
      GitHubApi.stub_advisory(GitHubAdvisoryFixtures.hex_advisory())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      lv
      |> form("#open-case-advisory-form", %{
        "form" => %{
          "advisory_url" => "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
        }
      })
      |> render_submit()

      assert {path, _flash} = assert_redirect(lv)
      assert path =~ ~r{^/cases/.+/github$}

      assert [%{title: "Header injection in acme_lib"}] = Cases.list_cases!(actor: poc)
    end

    test "the advisory dialog says when the app cannot reach the repository", %{
      conn: conn,
      poc: poc
    } do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      html =
        lv
        |> form("#open-case-advisory-form", %{
          "form" => %{
            "advisory_url" => "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
          }
        })
        |> render_change()

      assert html =~ "EEF CNA app"
    end

    test "a submit that bypasses the disabled button is still refused", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      lv
      |> form("#open-case-advisory-form", %{
        "form" => %{
          "advisory_url" => "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
        }
      })
      |> render_submit()

      assert Cases.list_cases!(actor: poc) == []

      assert lv
             |> element("#open-case-advisory-form")
             |> render() =~ "EEF CNA app is not installed"
    end

    test "a POC is offered a gh command where the app is not installed", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      html =
        lv
        |> form("#open-case-advisory-form", %{
          "form" => %{
            "advisory_url" => "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
          }
        })
        |> render_change()

      assert html =~ "Do it with gh"
      # The gh command replaces the submit: there is no credential to submit with.
      refute has_element?(lv, "#open-case-advisory-form button[type=submit]")

      lv |> element("button", "Do it with gh") |> render_click()

      assert render(lv) =~ "opens a case from it"

      command =
        lv
        |> element("#gh-command-text pre")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.text()
        |> String.replace(~r/\s+/, "")

      assert command =~
               "ghapi/repos/acme/acme_lib/security-advisories/GHSA-2cfg-hjmp-qrvw"

      assert command =~ "/api/github/manual/"
    end

    test "the answer to a gh open closes the dialogs and navigates to the case", %{
      conn: conn,
      poc: poc
    } do
      advisory =
        GitHubAdvisoryFixtures.otp_advisory()
        |> Map.put("credits", [])
        |> Map.put("credits_detailed", [])
        |> Map.put("vulnerabilities", [])

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      lv
      |> form("#open-case-advisory-form", %{
        "form" => %{"advisory_url" => advisory["html_url"]}
      })
      |> render_change()

      lv |> element("button", "Do it with gh") |> render_click()
      assert has_element?(lv, "#gh-command")

      # The command carries the request's id and its one-time token, and is
      # the only place the token is shown.
      command =
        lv
        |> element("#gh-command-text pre")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.text()
        |> String.replace(~r/\s+/, "")

      [_all, token] = Regex.run(~r/Bearer([A-Za-z0-9_.-]+)"/, command)
      [_all, id] = Regex.run(~r{/api/github/manual/([0-9a-f-]+)/result}, command)

      # The POC runs the command in their own terminal: the answer reaches
      # Varsel over the API, not through the page.
      build_conn()
      |> put_req_header("authorization", "Bearer #{token}")
      |> put_req_header("content-type", "application/json")
      |> post(~p"/api/github/manual/#{id}/result", JSON.encode!(advisory))
      |> json_response(200)

      case_id = Cases.get_github_manual_request!(id, actor: poc).case_id

      assert is_binary(case_id)

      # The redirect replaces the page, so both the advisory dialog and the
      # command modal go with it.
      assert_redirect(lv, ~p"/cases/#{case_id}/github")
    end

    test "no gh command is offered for an advisory a case holds already", %{
      conn: conn,
      poc: poc
    } do
      advisory = GitHubAdvisoryFixtures.hex_advisory()
      url = advisory["html_url"]

      # The advisory is on a repository the app cannot reach, so a gh command
      # is the only thing left to offer until a case holds it.
      Ash.Seed.seed!(Varsel.Cases.GitHubAdvisoryLink, %{
        case_id: Fixtures.open_case(poc, %{title: "Holds the advisory"}).id,
        ghsa_id: advisory["ghsa_id"],
        owner: "acme",
        repo: "acme_lib",
        html_url: url,
        state: :draft,
        advisory: advisory,
        fetched_at: DateTime.utc_now(:second)
      })

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      html =
        lv
        |> form("#open-case-advisory-form", %{"form" => %{"advisory_url" => url}})
        |> render_change()

      assert html =~ "EEF CNA app"
      refute html =~ "Do it with gh"
      assert html =~ "is already linked to another case"
      refute has_element?(lv, "#open-case-advisory-form button[type=submit]:not([disabled])")
    end

    test "a supporter may not prepare the gh open", %{supporter: supporter} do
      url = "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"

      refute Cases.can_prepare_manual_open?(supporter, url)
      assert {:error, _refused} = Cases.prepare_manual_open(url, actor: supporter)
    end

    test "an address that is no advisory is refused on the field", %{conn: conn, poc: poc} do
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      lv
      |> form("#open-case-advisory-form", %{
        "form" => %{"advisory_url" => "https://github.com/acme"}
      })
      |> render_submit()

      refute has_element?(lv, "#flash-error")
      assert has_element?(lv, "#open-case-advisory-form")

      assert lv
             |> element("#open-case-advisory-form")
             |> render() =~ "is not a GitHub advisory URL or GHSA id"
    end

    test "an advisory already linked to a case is refused on the field", %{conn: conn, poc: poc} do
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      GitHubApp.seed_installation(%{id: 7, account: "acme", repository_selection: :selected},
        repositories: ["acme/acme_lib"],
        token: "ghs_acme_lib"
      )

      GitHubApp.seed_user_installations(poc, [7])
      GitHubApi.stub_advisory(GitHubAdvisoryFixtures.hex_advisory())
      url = "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"

      Cases.open_case_from_github_advisory!(%{advisory_url: url}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      lv |> element("button", "Open case") |> render_click()
      lv |> element("ul.menu button[phx-value-choice=advisory]") |> render_click()

      lv
      |> form("#open-case-advisory-form", %{"form" => %{"advisory_url" => url}})
      |> render_submit()

      refute has_element?(lv, "#flash-error")

      assert lv
             |> element("#open-case-advisory-form")
             |> render() =~ "is already linked to another case"
    end

    test "the pipeline groups cases into a row per affected package, the ones without leading",
         %{conn: conn, poc: poc} do
      packaged = Fixtures.open_case(poc, %{title: "Packaged case"})
      Fixtures.add_affected_package(poc, packaged)
      Fixtures.open_case(poc, %{title: "Bare case"})

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases")

      rows =
        html
        |> LazyHTML.from_document()
        |> LazyHTML.query("[data-row]")
        |> Enum.map(&LazyHTML.text/1)

      assert [bare, packaged] = rows
      assert bare =~ "No package"
      assert bare =~ "Bare case"
      assert packaged =~ "acme_lib"
      assert packaged =~ "Packaged case"
    end

    test "a supporter only sees assigned cases, policy-scoped same as before", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      assigned = Fixtures.open_case(poc, %{title: "Assigned case"})
      Fixtures.open_case(poc, %{title: "Hidden case"})
      Cases.assign_case_user!(%{case_id: assigned.id, user_id: supporter.id}, actor: poc)

      {:ok, _lv, html} = conn |> log_in(supporter) |> live(~p"/cases")

      assert html =~ "Assigned case"
      refute html =~ "Hidden case"
    end

    test "faces switch via patch links and the URL carries the face", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "Pipeline case"})
      Fixtures.archived_case(:published, "Archived case", DateTime.utc_now())

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")
      assert html =~ "Pipeline case"
      refute html =~ "Archived case"

      html = lv |> element("a", "Archive") |> render_click()
      assert_patch(lv, ~p"/cases?face=archive&scope=all")
      assert html =~ "Archived case"
      refute html =~ "Pipeline case"

      # Deep link straight to the archive face restores it on load.
      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")
      assert html =~ "Archived case"
    end

    test "columns group by state, order newest-updated-first, and keep empty columns in place", %{
      conn: conn,
      poc: poc
    } do
      old = Fixtures.open_case(poc, %{title: "Older draft"})
      _new = Fixtures.open_case(poc, %{title: "Newer draft"})

      Ash.Seed.update!(old, %{updated_at: DateTime.shift(DateTime.utc_now(), day: -1)})

      review_case = Fixtures.open_case(poc, %{title: "In review"})
      Cases.request_case_review!(review_case, actor: poc)

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")

      # The newer draft renders before the older one (newest-in-state first).
      [_before, after_newer] = String.split(html, "Newer draft", parts: 2)
      assert String.contains?(after_newer, "Older draft")

      assert has_element?(lv, "[data-column=review]", "In review")
      # Approved is empty: the column stays, as a strip holding its title and
      # count and no cards.
      assert has_element?(lv, "#lane-approved", "Approved")
      refute has_element?(lv, "[data-column=approved] a")
    end

    test "a column lists every case it holds", %{conn: conn, poc: poc} do
      for n <- 1..9, do: Fixtures.open_case(poc, %{title: "Draft #{n}"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      assert lv
             |> element("[data-column=draft]")
             |> render()
             |> LazyHTML.from_fragment()
             |> LazyHTML.query("a")
             |> Enum.count() == 9
    end

    test "the package sort orders the rows, independently of the case sort, and persists in the URL",
         %{conn: conn, poc: poc} do
      for title <- ["Zeta one", "Zeta two"] do
        zeta = Fixtures.open_case(poc, %{title: title})
        Fixtures.add_affected_package(poc, zeta, %{product: "zeta_lib"})
      end

      alpha = Fixtures.open_case(poc, %{title: "Alpha one"})
      Fixtures.add_affected_package(poc, alpha, %{product: "alpha_lib"})

      row_order = fn html ->
        html
        |> LazyHTML.from_document()
        |> LazyHTML.query("[data-row]")
        |> Enum.map(fn row ->
          Enum.find(["zeta_lib", "alpha_lib"], &(LazyHTML.text(row) =~ &1))
        end)
      end

      # The package updated last leads by default.
      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases?sort=oldest")
      assert row_order.(html) == ["alpha_lib", "zeta_lib"]

      lv
      |> element(~s{#board-sort button[phx-click=sort_packages][phx-value-selection=cases]})
      |> render_click()

      assert_patched(lv, "/cases?packages=cases&sort=oldest")
      assert row_order.(render(lv)) == ["zeta_lib", "alpha_lib"]

      # The case sort keeps the package order it was given.
      lv
      |> element(~s{#board-sort button[phx-click=sort][phx-value-selection=title]})
      |> render_click()

      assert_patched(lv, "/cases?packages=cases&sort=title")
      assert row_order.(render(lv)) == ["zeta_lib", "alpha_lib"]

      # Returning to the default drops the parameter.
      lv
      |> element(~s{#board-sort button[phx-click=sort_packages][phx-value-selection=recent]})
      |> render_click()

      assert_patched(lv, "/cases?sort=title")
    end

    test "a drag asks which columns the case may move to, as the policies decide", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Movable draft"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      review_case = Cases.request_case_review!(case_record, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      render_hook(lv, "move_targets", %{"id" => review_case.id})
      assert_reply lv, %{targets: targets}
      assert Enum.sort(targets) == [:approved, :draft]

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases")
      render_hook(lv, "move_targets", %{"id" => review_case.id})
      assert_reply lv, %{targets: []}
    end

    test "dropping a card on an allowed column moves the case there", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Dragged draft"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")
      assert has_element?(lv, ~s([data-column=draft] a[draggable][data-card="#{case_record.id}"]))

      render_hook(lv, "move_case", %{"id" => case_record.id, "to" => "review"})

      assert has_element?(lv, "[data-column=review]", "Dragged draft")
      refute has_element?(lv, "[data-column=draft]", "Dragged draft")
    end

    test "a drop the workflow has no move for leaves the case where it is", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Stays a draft"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      for to <- ["approved", "publishing", "nowhere"] do
        render_hook(lv, "move_case", %{"id" => case_record.id, "to" => to})
      end

      assert has_element?(lv, "[data-column=draft]", "Stays a draft")
      assert Cases.get_case!(case_record.id, actor: poc).state == :draft
    end

    test "a drop the policies refuse says so and moves nothing", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Not theirs to approve"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      Cases.request_case_review!(case_record, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases")
      render_hook(lv, "move_case", %{"id" => case_record.id, "to" => "approved"})

      assert has_element?(lv, "[data-column=review]", "Not theirs to approve")
      assert has_element?(lv, "#flash-error")
    end

    test "the sort picker reorders the lanes and persists in the URL", %{conn: conn, poc: poc} do
      old = Fixtures.open_case(poc, %{title: "Older draft"})
      _new = Fixtures.open_case(poc, %{title: "Newer draft"})
      Ash.Seed.update!(old, %{updated_at: DateTime.shift(DateTime.utc_now(), day: -1)})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      lv
      |> element(~s{#board-sort button[phx-click=sort][phx-value-selection=oldest]})
      |> render_click()

      assert_patched(lv, "/cases?sort=oldest")

      html = render(lv)
      [_before, after_older] = String.split(html, "Older draft", parts: 2)
      assert String.contains?(after_older, "Newer draft")
    end

    test "a sort in the URL is applied on load; the default is left out of it", %{
      conn: conn,
      poc: poc
    } do
      old = Fixtures.open_case(poc, %{title: "Older draft"})
      _new = Fixtures.open_case(poc, %{title: "Newer draft"})
      Ash.Seed.update!(old, %{updated_at: DateTime.shift(DateTime.utc_now(), day: -1)})

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?sort=oldest")

      [_before, after_older] = String.split(html, "Older draft", parts: 2)
      assert String.contains?(after_older, "Newer draft")

      # Returning to the default drops the parameter rather than spelling it out.
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?sort=oldest")

      lv
      |> element(~s{#board-sort button[phx-click=sort][phx-value-selection=newest]})
      |> render_click()

      assert_patched(lv, "/cases")
    end

    test "the assignee filter lists the viewer first and the pipeline's assignees, and narrows the board",
         %{conn: conn, poc: poc, supporter: supporter} do
      # Opening assigns the opener.
      Fixtures.open_case(poc, %{title: "Only the POC's"})
      shared = Fixtures.open_case(poc, %{title: "Shared with the supporter"})
      Cases.assign_case_user!(%{case_id: shared.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?sort=oldest")

      options =
        lv
        |> element("#assignee-filter")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query("button[phx-value-selection]")
        |> LazyHTML.attribute("phx-value-selection")

      assert options == ["all", "me", supporter.id]
      assert has_element?(lv, "#assignee-filter input[type=search][data-menu-filter]")

      lv
      |> element(~s{#assignee-filter button[phx-value-selection="#{supporter.id}"]})
      |> render_click()

      assert_patched(lv, "/cases?assignee=#{supporter.id}&sort=oldest")
      assert has_element?(lv, "[data-column=draft]", "Shared with the supporter")
      refute has_element?(lv, "[data-column=draft]", "Only the POC's")
      # The column counts what the filter leaves.
      assert lv |> element("#lane-draft") |> render() =~ ~r/tabular-nums font-bold">\s*1\s*</

      lv |> element(~s{#assignee-filter button[phx-value-selection=me]}) |> render_click()
      assert_patched(lv, "/cases?assignee=me&sort=oldest")
      assert has_element?(lv, "[data-column=draft]", "Only the POC's")
      assert has_element?(lv, "[data-column=draft]", "Shared with the supporter")

      lv |> element(~s{#assignee-filter button[phx-value-selection=all]}) |> render_click()
      assert_patched(lv, "/cases?sort=oldest")
    end

    test "a package row links every registry the package ships to", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Ships to two registries"})
      package = Fixtures.add_affected_package(poc, case_record)

      for channel <- [
            %{purl_type: "hex", name: "acme_lib"},
            %{purl_type: "npm", name: "acme-lib"},
            %{
              purl_type: "oci",
              name: "acme_lib",
              qualifiers: %{"repository_url" => "ghcr.io/acme/acme_lib"}
            }
          ] do
        Cases.add_package_channel!(
          Map.merge(channel, %{case_id: case_record.id, affected_package_id: package.id}),
          actor: poc
        )
      end

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      assert has_element?(lv, ~s{[data-row] a[href="https://hex.pm/packages/acme_lib"]}, "Hex.pm")

      assert has_element?(
               lv,
               ~s{[data-row] a[href="https://www.npmjs.com/package/acme-lib"]},
               "npm"
             )

      assert has_element?(
               lv,
               ~s{[data-row] a[href="https://github.com/-/acme/packages/container/package/acme_lib"]},
               "Container registry"
             )
    end

    test "the assignee filter is for those who assign cases", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      Fixtures.open_case(poc, %{title: "Only the POC's"})
      shared = Fixtures.open_case(poc, %{title: "Shared with the supporter"})
      Cases.assign_case_user!(%{case_id: shared.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases?assignee=#{poc.id}")

      refute has_element?(lv, "#assignee-filter")
      assert has_element?(lv, "[data-column=draft]", "Shared with the supporter")
    end

    test "an assignee with nothing in the pipeline says so; an unknown one filters nothing", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      poc |> Fixtures.open_case(%{title: "Nobody's case"}) |> unassign_everyone(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?assignee=me")
      assert has_element?(lv, "#no-assigned-cases")
      refute has_element?(lv, "[data-row]")

      for assignee <- [supporter.id, "not-a-user"] do
        {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?#{[assignee: assignee]}")
        assert has_element?(lv, "[data-column=draft]", "Nobody's case")
        refute has_element?(lv, "#no-assigned-cases")
      end
    end

    test "a remembered sort and assignee are restored, and a reset returns to the defaults", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.open_case(poc, %{title: "Some draft"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      assert has_element?(
               lv,
               "#board-memory[phx-hook=BoardMemory]:not([data-sort]):not([data-packages])"
             )

      render_hook(lv, "restore_view", %{
        "sort" => "severity",
        "packages" => "name",
        "assignee" => "me"
      })

      assert_patched(lv, "/cases?assignee=me&packages=name&sort=severity")

      assert has_element?(
               lv,
               ~s{#board-memory[data-sort=severity][data-packages=name][data-assignee=me]}
             )

      # What the browser stored is not trusted to name a real order.
      render_hook(lv, "restore_view", %{"sort" => "sideways", "packages" => nil})
      assert_patched(lv, "/cases")

      render_hook(lv, "restore_view", %{"sort" => "oldest", "assignee" => "me"})
      render_hook(lv, "restore_view", %{})
      assert_patched(lv, "/cases")
      refute has_element?(lv, "#board-memory[data-sort]")
      refute has_element?(lv, "#board-memory[data-assignee]")
    end

    test "the page is marked when the browser force-refreshes it", %{conn: conn, poc: poc} do
      body = fn conn ->
        conn
        |> get(~p"/cases")
        |> html_response(200)
        |> LazyHTML.from_document()
        |> LazyHTML.query("body")
      end

      conn = log_in(conn, poc)

      assert conn |> body.() |> LazyHTML.attribute("data-force-reload") == []

      assert conn
             |> put_req_header("cache-control", "no-cache")
             |> body.()
             |> LazyHTML.attribute("data-force-reload") == [""]

      assert conn
             |> put_req_header("cache-control", "max-age=0")
             |> body.()
             |> LazyHTML.attribute("data-force-reload") == []
    end

    test "an unknown sort falls back to the default instead of failing", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "Some draft"})

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?sort=sideways")

      assert html =~ "Some draft"
      assert html =~ "Newest first"
    end

    test "the sort survives a search and a trip through the archive", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "bandit draft"})
      Fixtures.archived_case(:published, "bandit archived", DateTime.utc_now())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?sort=severity")

      lv |> form("#case-search", %{"query" => "bandit"}) |> render_change()
      assert_patched(lv, "/cases?q=bandit&sort=severity")

      lv |> element(~s{a[href*="face=archive"]}) |> render_click()
      assert_patch(lv) =~ "sort=severity"
    end

    test "the picker is a pipeline control and stays off the archive face", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.archived_case(:published, "An archived case", DateTime.utc_now())

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      refute html =~ ~s{id="board-sort"}
    end

    test "staleness: a card past its lane's threshold marks its age", %{
      conn: conn,
      poc: poc
    } do
      stale_review = Fixtures.open_case(poc, %{title: "Stale review case"})
      review_case = Cases.request_case_review!(stale_review, actor: poc)

      Ash.Seed.update!(review_case, %{updated_at: DateTime.shift(DateTime.utc_now(), day: -6)})

      fresh_review = Fixtures.open_case(poc, %{title: "Fresh review case"})
      Cases.request_case_review!(fresh_review, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      assert has_element?(
               lv,
               ~s{a[data-card="#{review_case.id}"] [data-stale]},
               "6 d"
             )

      refute has_element?(lv, ~s{a[data-card="#{fresh_review.id}"] [data-stale]})
    end

    test "review/approved cards without an assignee show the dashed needs-owner circle; draft doesn't",
         %{conn: conn, poc: poc} do
      # Opening assigns the opener, so an ownerless case is made by unassigning.
      poc |> Fixtures.open_case(%{title: "Unassigned draft"}) |> unassign_everyone(poc)
      unassigned_review = Fixtures.open_case(poc, %{title: "Unassigned review"})
      unassign_everyone(unassigned_review, poc)
      Cases.request_case_review!(unassigned_review, authorize?: false)

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases")

      # Both render; only the review card carries the needs-owner glyph.
      [_before, after_draft] = String.split(html, "Unassigned draft", parts: 2)
      [draft_card, _rest] = String.split(after_draft, "Unassigned review", parts: 2)
      refute draft_card =~ "Needs an owner"

      [_before2, after_review] = String.split(html, "Unassigned review", parts: 2)
      assert after_review =~ "Needs an owner"
    end

    test "a CVE ID with no case points at the CVEs tab", %{conn: conn, poc: poc} do
      Fixtures.published_cve_record("CVE-2026-50001", "Record without a case")
      Fixtures.open_case(poc, %{title: "An unrelated case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      html = lv |> form("#case-search", %{"query" => "CVE-2026-50001"}) |> render_change()

      # No case carries the ID, so the board is empty and the link is the only
      # thing telling the searcher where the record lives.
      refute html =~ "An unrelated case"
      assert html =~ "No active cases match"
      assert html =~ "1 match in"
      assert html =~ "CVEs →"
      assert has_element?(lv, ~s{a[href="/cves?q=CVE-2026-50001"]})
    end

    test "a search matching no CVE record shows no CVEs link", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "bandit smuggling"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      html = lv |> form("#case-search", %{"query" => "bandit"}) |> render_change()

      assert html =~ "bandit smuggling"
      refute html =~ "in CVEs"
    end

    test "both face tabs count matches while searching, on either face", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "bandit smuggling bug"})
      Fixtures.open_case(poc, %{title: "unrelated draft"})
      Fixtures.open_case(poc, %{title: "another unrelated draft"})
      Fixtures.archived_case(:published, "bandit archived report", DateTime.utc_now())
      Fixtures.archived_case(:published, "quiet unrelated record", DateTime.utc_now())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      tab_counts = fn lv ->
        for label <- ["Pipeline", "Archive"] do
          lv
          |> element("a", label)
          |> render()
          |> LazyHTML.from_fragment()
          |> LazyHTML.query(".tabular-nums")
          |> LazyHTML.text()
          |> String.trim()
        end
      end

      assert ["3", "2"] = tab_counts.(lv)

      # The active tab used to keep showing its total.
      lv |> form("#case-search", %{"query" => "bandit"}) |> render_change()
      assert ["1", "1"] = tab_counts.(lv)

      lv |> element("a", "Archive") |> render_click()
      assert ["1", "1"] = tab_counts.(lv)

      lv |> form("#case-search", %{"query" => ""}) |> render_change()
      assert ["3", "2"] = tab_counts.(lv)
    end

    test "the archive scope tabs count matches too", %{conn: conn, poc: poc} do
      Fixtures.archived_case(:published, "bandit archived report", DateTime.utc_now())
      Fixtures.archived_case(:published, "quiet unrelated record", DateTime.utc_now())
      Fixtures.archived_case(:closed, "closed bandit case", DateTime.utc_now())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      html = lv |> form("#case-search", %{"query" => "bandit"}) |> render_change()

      assert html =~ "bandit archived report"
      refute html =~ "quiet unrelated record"

      # "a" alone also matches the footer's "All CVEs".
      scope_count = fn label ->
        lv
        |> element(~s{a[href*="scope="]}, label)
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query(".tabular-nums")
        |> LazyHTML.text()
        |> String.trim()
      end

      assert scope_count.("All") == "2"
      assert scope_count.("Published") == "1"
      assert scope_count.("Closed") == "1"
    end

    test "search filters lanes in place and the inactive tab shows the cross-face match count", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.open_case(poc, %{title: "bandit smuggling bug"})
      Fixtures.open_case(poc, %{title: "unrelated draft"})
      Fixtures.archived_case(:published, "bandit archived report", DateTime.utc_now())
      # A non-matching archived row: the cross-face count must evaluate it
      # without :cve_id loaded (regression: NotLoaded is truthy, crashed
      # String.downcase/2).
      Fixtures.archived_case(:published, "quiet unrelated record", DateTime.utc_now())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases")

      html =
        lv
        |> form("#case-search", %{"query" => "bandit"})
        |> render_change()

      assert_patch(lv, ~p"/cases?q=bandit")
      assert html =~ "bandit smuggling bug"
      refute html =~ "unrelated draft"
      # The inactive Archive tab's count becomes the cross-face match count.
      assert html =~ "matches for &#39;bandit&#39;"

      # The Draft lane header shows the match count (1) while the query is
      # active — not the live total (2).
      assert lv |> element("#lane-draft") |> render() =~ ~r/tabular-nums font-bold">\s*1\s*</

      html = lv |> element("a", "Archive") |> render_click()
      assert html =~ "bandit archived report"

      # Clearing the query restores the live totals in the lane headers.
      lv |> element("a", "Pipeline") |> render_click()
      lv |> form("#case-search", %{"query" => ""}) |> render_change()
      assert lv |> element("#lane-draft") |> render() =~ ~r/tabular-nums font-bold">\s*2\s*</
    end

    test "lanes update live when a case changes state elsewhere", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Live moving case"})

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")
      assert html =~ "Live moving case"

      # An out-of-band transition must reach the lanes via the case:all echo.
      Cases.request_case_review!(case_record, actor: poc)

      html = render(lv)
      assert html =~ "Live moving case"
      assert has_element?(lv, "[data-column=review]", "Live moving case")
    end

    test "zero matches on the active face points across to the archive", %{conn: conn, poc: poc} do
      Fixtures.open_case(poc, %{title: "unrelated draft"})
      Fixtures.archived_case(:published, "only in archive bandit", DateTime.utc_now())

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?q=bandit")

      assert html =~ "No active cases match"
      assert html =~ "1 match in"
      refute html =~ "1 matches in"
      assert html =~ "Archive"
    end

    test "the archive names each row's affected package", %{conn: conn, poc: poc} do
      archived = Fixtures.archived_case(:published, "Archived row", DateTime.utc_now())

      # Seeded, not added: a published case is frozen against writes.
      package =
        Ash.Seed.seed!(Varsel.Cases.AffectedPackage, %{
          case_id: archived.id,
          vendor: "acme",
          product: "my_library",
          position: 0
        })

      Ash.Seed.seed!(Varsel.Cases.PackageChannel, %{
        case_id: archived.id,
        affected_package_id: package.id,
        kind: :package,
        purl_type: :hex,
        name: "my_library",
        position: 0
      })

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      assert html =~ "Archived row"
      # The header and the ecosystem/name split both match the CVE list, so
      # the two tables read alike.
      assert html =~ "Packages"
      assert html =~ "Hex"
      assert html =~ "my_library"
    end

    test "archive collates published + closed by archived-at descending, closed rows carry their date on state",
         %{conn: conn, poc: poc} do
      old_published =
        Fixtures.archived_case(:published, "Old published", ~U[2026-06-01 00:00:00Z])

      closed_between =
        Fixtures.archived_case(:closed, "Closed in between", ~U[2026-06-15 00:00:00Z])

      new_published =
        Fixtures.archived_case(:published, "New published", ~U[2026-07-01 00:00:00Z])

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      assert html =~ "Old published"
      assert html =~ "Closed in between"
      assert html =~ "New published"
      assert html =~ "● Closed · Jun 15"
      assert html =~ "● Published"

      # Interleaved by archived-at descending: newest published first, then
      # the closed row (Jun 15), then the oldest published row.
      new_at = html |> :binary.match("New published") |> elem(0)
      closed_at = html |> :binary.match("Closed in between") |> elem(0)
      old_at = html |> :binary.match("Old published") |> elem(0)
      assert new_at < closed_at
      assert closed_at < old_at

      [_, closed_id] = Enum.map([old_published, new_published], & &1.id)
      assert closed_id
      assert closed_between.state == :closed
    end

    test "the archive scope strip filters without resorting", %{conn: conn, poc: poc} do
      Fixtures.archived_case(:published, "A published case", DateTime.utc_now())
      Fixtures.archived_case(:closed, "A closed case", DateTime.utc_now())

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")
      assert html =~ "A published case"
      assert html =~ "A closed case"

      html = lv |> element("a", "Published") |> render_click()
      assert_patch(lv, ~p"/cases?face=archive&scope=published")
      assert html =~ "A published case"
      refute html =~ "A closed case"

      html = lv |> element("a", "Closed") |> render_click()
      assert_patch(lv, ~p"/cases?face=archive&scope=closed")
      assert html =~ "A closed case"
      refute html =~ "A published case"
    end

    test "archive rows navigate to the case, closed cases included", %{conn: conn, poc: poc} do
      published = Fixtures.archived_case(:published, "Nav published", DateTime.utc_now())
      closed = Fixtures.archived_case(:closed, "Nav closed", DateTime.utc_now())

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      lv |> element("#archive-row-#{published.id} a", "Nav published") |> render_click()
      assert_redirect(lv, ~p"/cases/#{published.id}")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")
      lv |> element("#archive-row-#{closed.id} a", "Nav closed") |> render_click()
      assert_redirect(lv, ~p"/cases/#{closed.id}")
    end

    test "archive paginates at 25 per page with prev/next and a jump-to-page input", %{
      conn: conn,
      poc: poc
    } do
      for n <- 1..26 do
        Fixtures.archived_case(
          :published,
          "Archived #{n}",
          DateTime.shift(DateTime.utc_now(), day: -n)
        )
      end

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")
      assert html =~ "26 cases"
      assert html =~ "of 2"
      # The oldest (26th) case is on page two, not page one.
      assert html =~ "Archived 25"
      refute html =~ "Archived 26"

      # Jump-to-page re-reads: the input's submit event must land AND swap
      # the rows, not just relabel the pager.
      html =
        lv
        |> element("#archive-pager form[phx-submit=jump_page]")
        |> render_submit(%{"page" => "2"})

      assert page_input_value(html) == "2"
      assert html =~ "Archived 26"
      refute html =~ "Archived 25"

      # Prev returns to page one with page one's rows.
      html = lv |> element("#archive-pager button[phx-value-page=prev]") |> render_click()
      assert page_input_value(html) == "1"
      assert html =~ "Archived 25"
      refute html =~ "Archived 26"
    end

    test "deep-linking straight to page 2 of the archive restores that page", %{
      conn: conn,
      poc: poc
    } do
      for n <- 1..26 do
        Fixtures.archived_case(
          :published,
          "Archived #{n}",
          DateTime.shift(DateTime.utc_now(), day: -n)
        )
      end

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive&page=2")

      assert page_input_value(html) == "2"
      assert html =~ "Archived 26"
    end

    test "empty archive shows the table card with a centered message and no pager", %{
      conn: conn,
      poc: poc
    } do
      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases?face=archive")

      assert html =~ "Nothing archived yet"
      refute html =~ "per page"
    end

    test "an entirely empty pipeline still renders its columns plus the helper line", %{
      conn: conn,
      poc: poc
    } do
      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases")

      for state <- ~w(submitted triage draft review approved) do
        assert has_element?(lv, "#lane-#{state}")
      end

      refute has_element?(lv, "#lane-publishing")
      assert html =~ "No active cases."
      assert html =~ "Open a case"
      assert html =~ "archive"
    end

    test "the empty board offers no way in to someone who cannot open a case", %{conn: conn} do
      collaborator = Fixtures.register_user("empty_board_collaborator")

      {:ok, _lv, html} = conn |> log_in(collaborator) |> live(~p"/cases")

      assert html =~ "No active cases."
      assert html =~ "archive"
      refute html =~ "Open a case"
    end
  end

  describe "the references panel" do
    defp references_section(html) do
      html
      |> String.split(~s(id="references"), parts: 2)
      |> List.last()
      |> String.split(~s(id="credits"), parts: 2)
      |> List.first()
    end

    test "stored references render as links carrying their tags", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Linked refs"})

      Cases.add_case_reference!(
        %{
          case_id: case_record.id,
          url: "https://example.com/advisory",
          tags: ["vendor-advisory"]
        },
        actor: poc
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      section = references_section(render(lv))

      assert section =~ ~s(href="https://example.com/advisory")
      assert section =~ "vendor-advisory"
      # Warn-toned outline, not a filled badge — same pill the public page uses.
      assert section =~ "border-warning/40"
    end

    test "a fix commit shows up as a derived reference, not a stored row", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      record = Fixtures.reserved_cve_record("CVE-#{year}-31900")
      case_record = Fixtures.open_case(poc, %{title: "Derived refs"})
      Cases.assign_case_cve_id!(case_record, %{cve_record_id: record.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      section = references_section(render(lv))

      assert section =~ "added on publish"
      assert section =~ "osv.dev"
      assert section =~ ~s(href="https://osv.dev/vulnerability/EEF-CVE-#{year}-31900")
      # Derived rows are read-only: no Remove control among them.
      refute section |> String.split("added on publish") |> List.last() =~ "Remove"
    end

    test "a case with neither stored nor derived references says so", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "No refs"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      section = references_section(render(lv))

      assert section =~ "None yet."
      refute section =~ "added on publish"
    end
  end

  describe "assigning a CVE ID" do
    test "the button opens a picker without assigning anything", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31001")
      case_record = Fixtures.open_case(poc, %{title: "Picker case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      html = lv |> element("button", "Assign CVE ID") |> render_click()

      assert html =~ "cve-picker-modal"
      assert html =~ "Take the next free ID"
      assert html =~ "Or choose a specific ID"
      # Opening the picker must not have taken an ID.
      assert Ash.get!(Case, case_record.id, authorize?: false).cve_record_id == nil
    end

    # A supporter cannot read the reservations, so an empty listing tells them
    # nothing about the pool — the picker must not report one either way.
    test "a supporter is offered the next free ID without a claim about the pool", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Supporter picker"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      html = lv |> element("button", "Assign CVE ID") |> render_click()

      assert html =~ "Assign the next free ID"
      refute html =~ "pool is empty"
      refute html =~ "Or choose a specific ID"
    end

    test "the auto path takes the lowest free ID of the year", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31003")
      lowest = Fixtures.reserved_cve_record("CVE-#{year}-31002")
      case_record = Fixtures.open_case(poc, %{title: "Auto case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Assign CVE ID") |> render_click()
      lv |> element("button", "Assign the next free ID") |> render_click()

      assert Ash.get!(Case, case_record.id, authorize?: false).cve_record_id == lowest.id
      # The workspace names the assigned ID; that is the feedback.
      assert render(lv) =~ "CVE-#{year}-31002"
    end

    test "the auto path offers no particular ID up front", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31009")
      case_record = Fixtures.open_case(poc, %{title: "No promise case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      html = lv |> element("button", "Assign CVE ID") |> render_click()

      assert html =~ "Assign the next free ID"
      refute html =~ "Assign CVE-#{year}-31009"
    end

    test "a chosen ID wins over the next free one", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31004")
      chosen = Fixtures.reserved_cve_record("CVE-#{year}-31005")
      case_record = Fixtures.open_case(poc, %{title: "Chosen case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Assign CVE ID") |> render_click()

      lv
      |> form("#choose-cve-id", %{cve_record_id: chosen.id})
      |> render_submit()

      assert Ash.get!(Case, case_record.id, authorize?: false).cve_record_id == chosen.id
      assert render(lv) =~ "CVE-#{year}-31005"
    end

    test "withheld IDs are offered below the free ones, with their reason", %{
      conn: conn,
      poc: poc
    } do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31006")
      held = Fixtures.reserved_cve_record("CVE-#{year}-31007")

      Ash.update!(held, %{withhold_reason: "Held by the old system"},
        action: :withhold,
        authorize?: false
      )

      case_record = Fixtures.open_case(poc, %{title: "Withheld pick case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      html = lv |> element("button", "Assign CVE ID") |> render_click()

      assert html =~ "withheld"
      assert html =~ "Held by the old system"
      # Both the reason and when the hold started, so overriding it is an
      # informed choice rather than a guess.
      assert html =~ "withheld #{Date.utc_today()}"
      assert html =~ "Assign the next free ID"

      lv
      |> form("#choose-cve-id", %{cve_record_id: held.id})
      |> render_submit()

      assert Ash.get!(Case, case_record.id, authorize?: false).cve_record_id == held.id
      assert Ash.get!(Varsel.CVE.CveRecord, held.id, authorize?: false).state == :draft
    end

    test "an empty pool says so instead of offering a broken button", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Empty pool case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      html = lv |> element("button", "Assign CVE ID") |> render_click()

      assert html =~ "No CVE IDs are available to assign."
      refute html =~ "Or choose a specific ID"
    end

    test "cancelling closes the picker and assigns nothing", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-31008")
      case_record = Fixtures.open_case(poc, %{title: "Cancel case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Assign CVE ID") |> render_click()
      lv |> element(~s{#cve-picker-modal button}, "Cancel") |> render_click()

      html = render(lv)
      refute html =~ "cve-picker-modal"
      assert Ash.get!(Case, case_record.id, authorize?: false).cve_record_id == nil
    end
  end

  describe "linking an upstream CVE" do
    @upstream_cve_id "CVE-2026-111497"

    defp stub_upstream_mitre do
      Req.Test.stub(Varsel.CVE.MitreCveApi, fn conn ->
        {"GET", ["api", "cve-id", @upstream_cve_id]} = {conn.method, conn.path_info}

        Req.Test.json(conn, %{
          "cve_id" => @upstream_cve_id,
          "cve_year" => "2026",
          "state" => "RESERVED",
          "owning_cna" => "[REDACTED]"
        })
      end)
    end

    test "a POC links a RESERVED upstream CVE from the picker", %{conn: conn, poc: poc} do
      stub_upstream_mitre()
      case_record = Fixtures.open_case(poc, %{title: "Upstream case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Assign CVE ID") |> render_click()
      lv |> form("#link-upstream-cve", %{cve_id: " #{@upstream_cve_id} "}) |> render_submit()

      case_record = Ash.load!(case_record, [:cve_id, :upstream_cve], authorize?: false)
      assert case_record.cve_id == @upstream_cve_id
      assert case_record.upstream_cve

      html = render(lv)
      refute html =~ "cve-picker-modal"
      assert html =~ ~s(title="Another CNA assigned this CVE.)
    end

    test "a supporter is not offered the upstream link", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Supporter upstream"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Assign CVE ID") |> render_click()

      refute has_element?(lv, "#link-upstream-cve")
    end

    test "closing an upstream case offers no rejection at MITRE", %{conn: conn, poc: poc} do
      stub_upstream_mitre()
      case_record = Fixtures.open_case(poc, %{title: "Close upstream"})
      Cases.link_case_upstream_cve!(case_record, @upstream_cve_id, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button[phx-value-modal=close]") |> render_click()

      assert has_element?(lv, "#close-case-form")
      refute has_element?(lv, ~s(input[name="cve_decision"][value="reject"]))

      lv |> form("#close-case-form", %{closed_reason: "Not affected"}) |> render_submit()

      assert %{state: :closed, cve_record_id: nil} =
               Ash.get!(Case, case_record.id, authorize?: false)

      assert render(lv) =~ "Case closed."
    end
  end

  describe "case detail" do
    test "a maintainer edits a package with its repository URL locked, and proposes a new one", %{
      conn: conn,
      poc: poc
    } do
      maintainer = Fixtures.register_user("case_live_maintainer")
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      Cases.assign_case_user!(
        %{case_id: case_record.id, user_id: maintainer.id, role: :maintainer},
        actor: poc
      )

      {:ok, lv, _html} = conn |> log_in(maintainer) |> live(~p"/cases/#{case_record.id}")

      lv
      |> element(~s{button[phx-click=edit_child][phx-value-type=package][phx-value-id="#{package.id}"]})
      |> render_click()

      assert has_element?(lv, ~s{#child-form input[name="child[repo_url]"][disabled]})
      assert has_element?(lv, "#child-form", "Point of Contact or supporter sets it")

      render_click(lv, "cancel_child")
      lv |> element(~s{button[phx-click=new_child][phx-value-type=package]}) |> render_click()

      assert render(lv) =~ "Add affected package (as a proposal)"
      assert has_element?(lv, ~s{#child-form input[name="reasoning"]})
    end

    test "a derivation the actor may no longer run says why it failed", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Derive refused"})
      Fixtures.add_affected_package(poc, case_record)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      # The row is deleted in the database, so no notification reloads the
      # page before the click.
      Varsel.Repo.query!(
        "DELETE FROM case_assignments WHERE case_id = $1 AND user_id = $2",
        [Ecto.UUID.dump!(case_record.id), Ecto.UUID.dump!(supporter.id)]
      )

      lv |> element(~s(button[phx-click="refresh_derivation"])) |> render_click()
      render_async(lv, 5000)

      assert has_element?(lv, "#flash-error", "Deriving failed:")
      refute has_element?(lv, "#flash-error", "Unexpected error")
      assert has_element?(lv, ~s(button[phx-click="refresh_derivation"]), "Derive the case")
    end

    test "view mode renders markdown content and cached derived ranges", %{conn: conn, poc: poc} do
      case_record =
        Fixtures.open_case(poc, %{
          title: "Markdown case",
          description_md: "Some **bold** claim",
          workarounds_md: "disable the acme integration"
        })

      package = Fixtures.add_affected_package(poc, case_record)

      channel =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            purl_type: "hex",
            name: "acme_lib"
          },
          actor: poc
        )

      repository =
        package
        |> Ash.load!(:channels, authorize?: false)
        |> Map.fetch!(:channels)
        |> Enum.find(&(&1.version_type == :git))

      intro_sha = String.duplicate("a", 40)

      cache = %{
        "channels" => %{
          channel.id => %{
            "versions" => [
              %{
                "version" => "1.0.0",
                "lessThan" => "2.0.0",
                "status" => "affected",
                "versionType" => "semver"
              }
            ],
            "pending" => [],
            "issues" => []
          },
          repository.id => %{
            "versions" => [
              %{
                "version" => intro_sha,
                "lessThan" => "*",
                "status" => "affected",
                "versionType" => "git"
              }
            ],
            "pending" => [],
            "issues" => []
          }
        },
        "issues" => ["no introduced boundary fact recorded"]
      }

      now = DateTime.utc_now()

      Ash.Seed.update!(package, %{
        derivation_cache: cache,
        derivation_cached_at: now,
        updated_at: now
      })

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # Markdown renders as HTML, including the sections beyond the description.
      assert html =~ "<strong>bold</strong>"
      assert html =~ "Workarounds"
      assert html =~ "disable the acme integration"

      # Each channel's cached range renders through the published record's own
      # range list, so the bounds are separate elements rather than one string.
      hex_range = lv |> element("#channel-#{channel.id} .affected-range") |> render()
      assert hex_range =~ "1.0.0"
      assert hex_range =~ "2.0.0"

      repository_range = lv |> element("#channel-#{repository.id} .affected-range") |> render()
      assert repository_range =~ "aaaaaaa"

      assert html =~ "pkg:github/acme/acme_lib"
      assert html =~ "no introduced boundary fact recorded"
      assert html =~ "derived"
    end

    test "renders content, allows editing in draft", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Editable case"})

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      assert html =~ "Editable case"
      assert html =~ "Summary"

      # The band kicker carries the muted opened-date fragment.
      assert html =~ "draft opened"

      # The section rail is a SectionRail-hook nav and includes Severity.
      assert html =~ ~s(phx-hook="SectionRail")
      assert html =~ ~s(href="#severity")

      # The severity card's empty state: no chip, just the invitation.
      assert has_element?(lv, "#severity p", "None yet.")

      assert has_element?(
               lv,
               ~s{#severity button[phx-click=new_child][phx-value-type=metric]},
               "Add scenario"
             )

      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Renamed case"}})
      |> render_submit()

      assert Ash.get!(Case, case_record.id, authorize?: false).title == "Renamed case"
      assert render(lv) =~ "Renamed case"
    end

    test "a date-public suggestion renders against the current date", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.edit_case!(case_record, %{date_public: ~U[2026-11-01 09:30:15Z]}, actor: poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.propose_date_public!(
          %{case_id: case_record.id, value: ~U[2026-11-10 17:41:33Z]},
          actor: supporter
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert lv |> element("#case-date-public time") |> render() =~ "2026-11-01 09:30:15 UTC"

      card = lv |> element("#suggestion-#{proposal.id}") |> render()
      assert card =~ "2026-11-01T09:30:15Z"
      assert card =~ "2026-11-10T17:41:33Z"
    end

    test "the summary editor sets the date public and keeps its seconds", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      Cases.edit_case!(case_record, %{date_public: ~U[2026-11-01 09:30:15Z]}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      assert lv |> element("#form_date_public[value='2026-11-01T09:30:15']") |> has_element?()

      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Renamed"}})
      |> render_submit()

      assert render(lv) =~ "2026-11-01 09:30:15 UTC"

      assert Ash.get!(Case, case_record.id, authorize?: false).date_public ==
               ~U[2026-11-01 09:30:15Z]

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=summary]})
      |> render_click()

      lv
      |> form("#case-content-form", %{"form" => %{"date_public" => "2026-11-05T12:00"}})
      |> render_submit()

      assert lv |> element("#case-date-public time") |> render() =~ "2026-11-05 12:00:00 UTC"
    end

    test "the header and the disclosure panel show the TLP marking, and the panel changes it", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#case-tlp", "TLP:RED")
      assert has_element?(lv, "#case-disclosure", "TLP:RED")
      refute has_element?(lv, "#case-tlp-caveat")

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=disclosure]})
      |> render_click()

      assert has_element?(lv, "#case-disclosure-form #form_tlp_label_red[checked]")

      lv
      |> form("#case-disclosure-form", %{
        "form" => %{"tlp" => %{"label" => "amber_strict", "caveat" => "The security WG only."}}
      })
      |> render_submit()

      assert %Tlp{label: :amber_strict, caveat: "The security WG only."} =
               Ash.get!(Case, case_record.id, authorize?: false).tlp

      assert lv |> element("#case-tlp") |> render() =~ "TLP:AMBER+STRICT +CAVEAT"
      assert lv |> element("#case-tlp-caveat") |> render() =~ "The security WG only."
    end

    test "on the Disclosure tab, someone who may not edit suggests, with no toggle to flip", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      collaborator = Fixtures.register_user("disclosure_collaborator")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: collaborator.id}, actor: poc)

      {:ok, lv, _html} =
        conn |> log_in(collaborator) |> live(~p"/cases/#{case_record.id}/disclosure")

      refute has_element?(lv, "#suggest-toggle")

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=disclosure]})
      |> render_click()

      lv
      |> form("#case-disclosure-form", %{
        "form" => %{"tlp" => %{"label" => "red", "caveat" => "Not the upstream vendor."}}
      })
      |> render_submit()

      assert [proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert proposal.field_name == "tlp"

      assert proposal.proposed_value == %{
               "value" => %{"label" => "red", "caveat" => "Not the upstream vendor."}
             }

      assert has_element?(
               lv,
               "#disclosure #suggestion-#{proposal.id} .tlp-red",
               "TLP:RED +CAVEAT"
             )
    end

    test "on the Disclosure tab, someone who may edit edits directly", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} =
        conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}/disclosure")

      refute has_element?(lv, "#suggest-toggle")

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=disclosure]})
      |> render_click()

      lv
      |> form("#case-disclosure-form", %{
        "form" => %{"tlp" => %{"label" => "green", "caveat" => ""}}
      })
      |> render_submit()

      assert [] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert Ash.get!(Case, case_record.id, authorize?: false).tlp.label == :green
      assert lv |> element("#case-tlp") |> render() =~ "TLP:GREEN"
    end

    test "the disclosure panel sets the planned disclosure date and flags a passed one", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert lv |> element("#case-planned-disclosure") |> render() =~ "not set"

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=disclosure]})
      |> render_click()

      assert has_element?(lv, "#form_planned_disclosure_at[min]")

      lv
      |> form("#case-disclosure-form", %{
        "form" => %{"planned_disclosure_at" => "2026-01-15T09:30:00"}
      })
      |> render_submit()

      assert Ash.get!(Case, case_record.id, authorize?: false).planned_disclosure_at ==
               ~U[2026-01-15 09:30:00Z]

      planned = lv |> element("#case-planned-disclosure") |> render()
      assert planned =~ "2026-01-15 09:30 UTC"
      assert planned =~ "passed"

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=disclosure]})
      |> render_click()

      assert has_element?(lv, "#form_planned_disclosure_at[min='2026-01-15T09:30:00']")
    end

    test "a planned disclosure suggestion renders in the disclosure panel", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.propose_planned_disclosure!(
          %{case_id: case_record.id, value: ~U[2030-03-01 12:00:00Z]},
          actor: supporter
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert lv |> element("#disclosure #suggestion-#{proposal.id}") |> render() =~
               "2030-03-01T12:00:00Z"
    end

    test "a TLP suggestion renders in the disclosure panel", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.propose_tlp!(%{case_id: case_record.id, value: %{label: :green}}, actor: supporter)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/disclosure")

      assert has_element?(lv, "#disclosure #suggestion-#{proposal.id} .tlp-red", "TLP:RED")
      assert has_element?(lv, "#disclosure #suggestion-#{proposal.id} .tlp-green", "TLP:GREEN")
    end

    test "markdown fields preview the rendered HTML and keep unsaved edits", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Markdown case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      # Type into the description (unsaved), then switch that field to preview.
      lv
      |> form("#case-content-form", %{
        "form" => %{"description_md" => "Uses `zip:unzip/1` **unsafely**."}
      })
      |> render_change()

      html =
        lv
        |> element("#case-description-md button[phx-value-mode=preview]")
        |> render_click()

      assert html =~ "<code>zip:unzip/1</code>"
      assert html =~ "<strong>unsafely</strong>"

      # The textarea stays in the DOM (hidden), so submitting mid-preview
      # still saves the unsaved edit.
      lv
      |> form("#case-content-form")
      |> render_submit()

      case_record = Ash.get!(Case, case_record.id, authorize?: false)
      assert case_record.description_md == "Uses `zip:unzip/1` **unsafely**."

      # Saving closes the editor; reopening shows the saved markdown.
      html =
        lv
        |> element(~s{button[phx-click=edit_section][phx-value-section=summary]})
        |> render_click()

      assert html =~ "Uses `zip:unzip/1` **unsafely**."
    end

    test "the CVSS calculator scores toggle selections and persists the vector", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "CVSS case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # The calculator is the scenario modal's editor; the first scenario is GENERAL.
      lv
      |> element(~s{#severity button[phx-click=new_child][phx-value-type=metric]})
      |> render_click()

      assert has_element?(lv, ~s{#child-form textarea[name="child[scenario]"]}, "GENERAL")

      # First toggle starts from the all-benign baseline (0.0 NONE), then
      # raising vulnerable-system confidentiality to High yields a real score.
      # The extra "value" => "" emulates the browser merging the clicked
      # button's empty DOM value into the payload (regression: it must not
      # clobber the selection).
      html =
        lv
        |> element(~s{#metric-cvss-v4 button[phx-value-code="VC"][phx-value-selection="H"]})
        |> render_click(%{"value" => ""})

      assert html =~ "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
      assert html =~ "8.7"
      assert html =~ "HIGH 8.7"

      # Submitting the form persists the built vector through the CVSS type.
      lv
      |> form("#child-form")
      |> render_submit()

      assert [metric] =
               Cases.list_case_metrics!(
                 query: [filter: [case_id: case_record.id]],
                 authorize?: false
               )

      assert metric.scenario == "GENERAL"

      assert metric.cvss_v4.vector ==
               "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

      assert metric.cvss_v4.score == 8.7
      assert metric.cvss_v4.severity == :high

      # At rest the row shows one tinted chip (rating + score) beside the
      # truncated mono vector.
      html = lv |> element("#severity-row-#{metric.id}") |> render()
      assert html =~ "sev-high"
      assert html =~ "HIGH 8.7"
      assert html =~ "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

      # Saving closes the modal; Edit reopens the calculator on the row.
      lv
      |> element(~s{#severity-row-#{metric.id} button[phx-click=edit_child]})
      |> render_click()

      # A pasted vector updates the toggles: physical attack vector selected.
      lv
      |> element(~s{#metric-cvss-v4 input[name="child[cvss_v4]"]})
      |> render_keyup(%{
        "value" => "CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"
      })

      assert lv
             |> element(~s{#metric-cvss-v4 button[phx-value-code="AV"][phx-value-selection="P"]})
             |> render() =~ "btn-primary"

      # Garbage flags an invalid vector instead of scoring.
      html =
        lv
        |> element(~s{#metric-cvss-v4 input[name="child[cvss_v4]"]})
        |> render_keyup(%{"value" => "CVSS:4.0/bogus"})

      assert html =~ "invalid vector"
    end

    test "a further scenario starts blank and shows its text under the score", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "CVSS case"})
      vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
      Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: vector}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv
      |> element(~s{#severity button[phx-click=new_child][phx-value-type=metric]})
      |> render_click()

      refute has_element?(lv, ~s{#child-form textarea[name="child[scenario]"]}, "GENERAL")

      rce = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"

      lv
      |> form("#child-form", %{
        "child" => %{"scenario" => "Built without stack protection", "cvss_v4" => rce}
      })
      |> render_submit()

      assert [
               %{scenario: "GENERAL"},
               %{scenario: "Built without stack protection"} = scenario
             ] = Ash.load!(case_record, [:metrics], authorize?: false).metrics

      assert lv |> element("#severity-row-#{scenario.id}") |> render() =~
               "Built without stack protection"
    end

    test "suggest mode proposes a scenario from the modal", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "CVSS case"})
      vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      lv |> element("#suggest-toggle input") |> render_click()

      lv
      |> element(~s{#severity button[phx-click=new_child][phx-value-type=metric]})
      |> render_click()

      lv
      |> form("#child-form", %{"child" => %{"cvss_v4" => vector}})
      |> render_submit()

      assert [%{target: :metric, operation: :insert, proposed_value: %{"value" => payload}}] =
               Cases.list_open_case_proposals!(case_record.id, actor: poc)

      assert %{"scenario" => "GENERAL", "cvss_v4" => ^vector} = payload
      assert render(lv) =~ "Created 1 proposal(s)."
    end

    test "walks the review lifecycle", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button", "Request review") |> render_click()
      assert Ash.get!(Case, case_record.id, authorize?: false).state == :review

      lv |> element("button", "Approve") |> render_click()
      assert Ash.get!(Case, case_record.id, authorize?: false).state == :approved

      # A POC still edits an approved case directly, so suggesting stays off.
      assert has_element?(lv, "#suggest-toggle input:not([checked])")

      lv |> element("button", "Reopen") |> render_click()
      assert Ash.get!(Case, case_record.id, authorize?: false).state == :draft
      assert has_element?(lv, "#suggest-toggle input:not([checked])")
    end

    test "a supporter's case with no POC assigned can still be sent to review", %{conn: conn} do
      supporter = Fixtures.register_user("review_unassigned_supporter", :supporter)
      case_record = Fixtures.open_case(supporter)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button[phx-value-action=request_review]") |> render_click()

      render(lv)
      assert has_element?(lv, "#flash-info", "Review requested.")
    end

    test "adds an affected package through the modal", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv |> element("button[phx-value-type=package]", "Custom package") |> render_click()
      assert render(lv) =~ "Add affected package"

      lv |> element("button[phx-click=add_program_file]") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "vendor" => "acme",
          "product" => "acme_lib",
          "repo_url" => "https://github.com/acme/acme_lib",
          "program_files" => %{
            "0" => %{
              "path" => "lib/acme.ex",
              "modules" => "ssh, ssl",
              "routines" => "ssh:connect/2"
            }
          }
        }
      })
      |> render_submit()

      case_record = Ash.load!(case_record, [:affected_packages], authorize?: false)
      assert [package] = case_record.affected_packages

      assert [%{path: "lib/acme.ex", modules: ["ssh", "ssl"], routines: ["ssh:connect/2"]}] =
               package.program_files

      assert render(lv) =~ "acme_lib"

      # Editing renders the stored rows as nested inputs and round-trips.
      lv
      |> element(~s{button[phx-value-type=package][phx-value-id="#{package.id}"]}, "Edit")
      |> render_click()

      assert lv |> element(~s{input[name="child[program_files][0][path]"]}) |> render() =~
               "lib/acme.ex"

      assert lv |> element(~s{input[name="child[program_files][0][modules]"]}) |> render() =~
               "ssh, ssl"

      lv
      |> form("#child-form", %{
        "child" => %{
          "program_files" => %{
            "0" => %{"path" => "lib/acme.ex", "modules" => "ssh", "routines" => ""}
          }
        }
      })
      |> render_submit()

      package = Ash.get!(Cases.AffectedPackage, package.id, authorize?: false)
      assert [%{path: "lib/acme.ex", modules: ["ssh"], routines: []}] = package.program_files
      assert render(lv) =~ "acme_lib"
    end

    test "adds an Erlang/OTP package through the preset modal", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv |> element("button[phx-value-type=package_otp]", "Erlang/OTP") |> render_click()
      assert render(lv) =~ "Add Erlang/OTP package"

      intro_sha = String.duplicate("a", 40)
      fix_sha = String.duplicate("b", 40)

      lv |> element("button[phx-click=add_program_file]") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "applications" => "ssh, ssl",
          "introduced_commit" => intro_sha,
          "fixed_commits" => fix_sha,
          "program_files" => %{
            "0" => %{
              "path" => "lib/ssh/src/ssh_sftpd.erl",
              "modules" => "ssh_sftpd",
              "routines" => "ssh_sftpd:handle_op/4"
            }
          }
        }
      })
      |> render_submit()

      case_record =
        Ash.load!(case_record, [affected_packages: [:channels, :version_events]], authorize?: false)

      assert [package] = case_record.affected_packages
      assert package.vendor == "Erlang"
      assert package.product == "OTP"

      assert [%{name: "ssh"}, %{name: "ssl"}, %{name: "otp"}, %{purl_type: "github"}] =
               package.channels

      assert MapSet.new(package.version_events, &{&1.event, &1.commit_sha}) ==
               MapSet.new([{:introduced, intro_sha}, {:fixed, fix_sha}])

      assert render(lv) =~ "Erlang / OTP"
    end

    test "the since-creation checkbox sets the OTP root commit as introduced", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv |> element("button[phx-value-type=package_otp]", "Erlang/OTP") |> render_click()

      # Checking the box expands into the (now read-only) commit input.
      lv
      |> form("#child-form", %{"child" => %{"affected_since_creation" => "true"}})
      |> render_change()

      root = Preset.otp_root_commit()

      assert has_element?(
               lv,
               ~s{#child-form input[name="child[introduced_commit]"][readonly][value="#{root}"]}
             )

      lv
      |> form("#child-form", %{
        "child" => %{"applications" => "ssh", "affected_since_creation" => "true"}
      })
      |> render_submit()

      case_record =
        Ash.load!(case_record, [affected_packages: [:version_events]], authorize?: false)

      assert [package] = case_record.affected_packages
      assert [event] = package.version_events
      assert event.event == :introduced
      assert event.commit_sha == root

      assert render(lv) =~ "Erlang / OTP"
    end

    test "adds a channel-scoped boundary fact through the modal", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      package =
        Cases.add_otp_affected_package!(
          %{case_id: case_record.id, applications: ["inets", "ftp"]},
          actor: poc,
          load: [:channels]
        )

      inets_channel = Enum.find(package.channels, &(&1.name == "inets"))

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element(~s{button[phx-value-affected_package_id="#{package.id}"]}, "Add boundary")
      |> render_click()

      # The modal offers the package's channels for scoping.
      html = render(lv)
      assert html =~ "All channels (package-wide)"
      assert html =~ "pkg:otp/inets"

      lv
      |> form("#child-form", %{
        "child" => %{
          "event" => "fixed",
          "version" => "7.0",
          "package_channel_id" => inets_channel.id,
          "note" => "ftp code moved out of inets"
        }
      })
      |> render_submit()

      package = Ash.load!(package, [:version_events], authorize?: false)
      assert [event] = package.version_events
      assert event.event == :fixed
      assert event.version == "7.0"
      assert event.package_channel_id == inets_channel.id

      # The events table shows the scope badge.
      assert render(lv) =~ "pkg:otp/inets"
    end

    test "the channel card lists both channel kinds and the repository", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "hex",
          name: "acme_lib"
        },
        actor: poc
      )

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          kind: :service,
          domain: "acme.example"
        },
        actor: poc
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "pkg:hex/acme_lib"
      assert html =~ "acme.example"
      assert html =~ "pkg:github/acme/acme_lib"
      refute html =~ "implicit"
    end

    test "the channel modal authors kind, purl type and version type", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      Fixtures.add_affected_package(poc, case_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element("button[phx-click=new_child][phx-value-type=channel]", "Add channel")
      |> render_click()

      modal = render(lv)

      assert modal =~ "Kind"
      assert modal =~ "Purl type"
      assert modal =~ "Version type"
      assert modal =~ "Version flavors"
      assert modal =~ "Versions override"
      assert modal =~ "Entry override"
    end

    test "the channel modal authors the versions_override escape hatch as JSON text", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element("button[phx-click=new_child][phx-value-type=channel]", "Add channel")
      |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "kind" => "package",
          "purl_type" => "hex",
          "name" => "acme_lib",
          "versions_override" =>
            ~s([{"version": "0", "lessThan": "1.2.3", "status": "affected", "versionType": "semver"}])
        }
      })
      |> render_submit()

      package = Ash.load!(package, [:channels], authorize?: false)
      assert [channel] = Enum.filter(package.channels, &(&1.purl_type == "hex"))

      assert channel.versions_override == [
               %{
                 "version" => "0",
                 "lessThan" => "1.2.3",
                 "status" => "affected",
                 "versionType" => "semver"
               }
             ]

      # Re-opening the edit modal shows the stored override back as JSON.
      lv
      |> element(
        ~s{button[phx-click=edit_child][phx-value-type=channel][phx-value-id="#{channel.id}"]},
        "Edit"
      )
      |> render_click()

      assert render(lv) =~ "&quot;version&quot;: &quot;0&quot;"
    end

    test "malformed versions_override JSON is rejected with a field error", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      Fixtures.add_affected_package(poc, case_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element("button[phx-click=new_child][phx-value-type=channel]", "Add channel")
      |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "kind" => "package",
          "purl_type" => "hex",
          "name" => "acme_lib",
          "versions_override" => "not json"
        }
      })
      |> render_submit()

      assert render(lv) =~ "is not valid JSON"
    end

    test "adds a reference with tag checkboxes and custom x_ tags", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv |> element("button[phx-value-type=reference]", "Add reference") |> render_click()
      html = render(lv)
      assert html =~ "vendor-advisory"
      assert html =~ ~s(type="checkbox")

      lv
      |> form("#child-form", %{
        "child" => %{
          "url" => "https://github.com/acme/acme_lib/security/advisories/GHSA-x",
          "name" => "GHSA-x: Information disclosure",
          "tags" => ["", "vendor-advisory", "related"],
          "custom_tags" => "x_version-scheme"
        }
      })
      |> render_submit()

      case_record = Ash.load!(case_record, [:references], authorize?: false)
      assert [reference] = case_record.references
      assert reference.tags == ["vendor-advisory", "related", "x_version-scheme"]
      assert reference.name == "GHSA-x: Information disclosure"
      assert render(lv) =~ "GHSA-x: Information disclosure"

      # Editing shows the stored tags: checkboxes reflect the standard ones,
      # the custom input carries the x_ tag.
      lv
      |> element(~s{button[phx-click=edit_child][phx-value-type=reference]}, "Edit")
      |> render_click()

      html = render(lv)
      assert html =~ ~s(value="vendor-advisory" checked)
      assert html =~ ~s(value="x_version-scheme")

      # Unchecking everything clears the tags (the hidden sentinel submits).
      lv
      |> form("#child-form", %{"child" => %{"tags" => [""], "custom_tags" => ""}})
      |> render_submit()

      case_record = Ash.load!(case_record, [:references], authorize?: false)
      assert [%{tags: []}] = case_record.references
      refute render(lv) =~ ~s(value="vendor-advisory" checked)
    end

    test "references append without a position field and reorder by drag & drop", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      for url <- ["https://example.com/first", "https://example.com/second"] do
        lv |> element("button[phx-value-type=reference]", "Add reference") |> render_click()
        refute render(lv) =~ "Position (advisory first)"

        lv
        |> form("#child-form", %{"child" => %{"url" => url}})
        |> render_submit()
      end

      case_record = Ash.load!(case_record, [:references], authorize?: false)

      assert [
               %{url: "https://example.com/first", position: 0},
               %{url: "https://example.com/second", position: 1}
             ] =
               Enum.sort_by(case_record.references, & &1.position)

      # The hook pushes the ids in their new DOM order.
      [first, second] = Enum.sort_by(case_record.references, & &1.position)

      lv
      |> element("#references-rows")
      |> render_hook("reorder_references", %{"ids" => [second.id, first.id]})

      case_record = Ash.load!(case_record, [:references], authorize?: false)

      assert [
               %{url: "https://example.com/second", position: 0},
               %{url: "https://example.com/first", position: 1}
             ] =
               Enum.sort_by(case_record.references, & &1.position)

      # The rendered list follows the new order.
      html = render(lv)
      {second_at, _} = :binary.match(html, "https://example.com/second")
      {first_at, _} = :binary.match(html, "https://example.com/first")
      assert second_at < first_at
    end

    test "CWE/CAPEC rows link to the official pages and the modal autocompletes", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.seed_weakness(613, "Insufficient Session Expiration")
      Fixtures.seed_weakness(79, "Improper Neutralization of Input During Web Page Generation")
      Fixtures.seed_attack_pattern(593, "Session Hijacking")

      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      # The add modal offers the catalog as a datalist…
      lv |> element("button[phx-value-type=weakness]", "Add CWE") |> render_click()
      html = render(lv)
      assert html =~ ~s(<datalist id="cwe-options">)
      assert html =~ "CWE-79 Improper Neutralization"

      # …and an autocompleted "CWE-<id> <name>" value resolves to the id.
      lv
      |> form("#child-form", %{
        "child" => %{"cwe_id" => "CWE-613 Insufficient Session Expiration"}
      })
      |> render_submit()

      lv |> element("button[phx-value-type=impact]", "Add CAPEC") |> render_click()

      lv
      |> form("#child-form", %{"child" => %{"capec_id" => "593"}})
      |> render_submit()

      case_record = Ash.load!(case_record, [:weaknesses, :impacts], authorize?: false)
      assert [%{cwe_id: 613}] = case_record.weaknesses
      assert [%{capec_id: 593}] = case_record.impacts

      # The rows link to the official definitions.
      html = render(lv)
      assert html =~ ~s(href="https://cwe.mitre.org/data/definitions/613.html")
      assert html =~ ~s(href="https://capec.mitre.org/data/definitions/593.html")
    end

    test "an impact's description is edited in the modal and rendered under its row", %{
      conn: conn,
      poc: poc
    } do
      Fixtures.seed_attack_pattern(593, "Session Hijacking")
      case_record = Fixtures.open_case(poc)
      impact = Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 593}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv |> element("#impacts-row-#{impact.id} button", "Edit") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{"capec_id" => "593", "description_md" => "A session **outlives** logout."}
      })
      |> render_submit()

      assert Ash.get!(Cases.CaseImpact, impact.id, authorize?: false).description_md ==
               "A session **outlives** logout."

      html = render(lv)
      assert html =~ "CAPEC-593"
      assert html =~ "A session <strong>outlives</strong> logout."
    end

    test "credits carry several types and list by name, without drag & drop", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      for {name, types} <- [
            {"Bob Fixer", ["remediation_developer", "finder"]},
            {"alice Finder", ["finder"]}
          ] do
        lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

        lv
        |> form("#credit-handle-form", %{"credit" => %{"name" => name, "credit_types" => types}})
        |> render_submit()
      end

      assert [
               %{name: "alice Finder", credit_types: [:finder]},
               %{name: "Bob Fixer", credit_types: [:finder, :remediation_developer]}
             ] = Ash.load!(case_record, [:credits], authorize?: false).credits

      refute has_element?(lv, "#credits-rows[phx-hook]")
      refute has_element?(lv, ~s{#credits-rows span[aria-hidden="true"]})

      assert lv
             |> element("#credits-rows")
             |> render()
             |> LazyHTML.from_fragment()
             |> LazyHTML.query("li .badge")
             |> Enum.map(&LazyHTML.text/1)
             |> Enum.map(&String.trim/1) == ["finder", "finder", "remediation developer"]
    end

    test "a credit with every type unchecked is refused", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      lv
      |> form("#credit-handle-form", %{"credit" => %{"name" => "Nobody", "credit_types" => [""]}})
      |> render_submit()

      assert has_element?(lv, "#credit-handle-form .text-error")
      assert Ash.load!(case_record, [:credits], authorize?: false).credits == []
    end

    test "the credit picker credits an account as it asked to be", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("credited_member")

      Varsel.Accounts.set_user_credit!(
        member,
        %{credit_name: "Mem Ber", credit_organization: "EEF"},
        actor: member
      )

      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      lv
      |> form("#credit-user-form", %{
        "credit_account" => %{
          "user_id" => member.id,
          "credit_types" => ["analyst", "coordinator"]
        }
      })
      |> render_submit()

      [credit] = Ash.load!(case_record, [:credits], authorize?: false).credits
      assert credit.user_id == member.id
      assert credit.credit_types == [:analyst, :coordinator]

      html = render(lv)
      assert html =~ "Mem Ber / EEF"
      assert html =~ "github/credited_member"
      assert has_element?(lv, ~s{button[phx-click=refresh_credit][phx-value-id="#{credit.id}"]})
    end

    test "the credit picker shows a person credited twice on the form", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("credited_twice")
      case_record = Fixtures.open_case(poc)

      Cases.add_case_credit!(
        %{case_id: case_record.id, user_id: member.id, credit_types: [:finder]},
        actor: poc
      )

      Cases.add_case_credit!(%{case_id: case_record.id, name: "Ann", credit_types: [:finder]},
        actor: poc
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      lv
      |> form("#credit-user-form", %{
        "credit_account" => %{"user_id" => member.id, "credit_types" => ["analyst"]}
      })
      |> render_submit()

      lv
      |> form("#credit-handle-form", %{
        "credit" => %{"name" => "ann", "credit_types" => ["analyst"]}
      })
      |> render_submit()

      assert has_element?(lv, "#credit-user-form .text-error", "is already credited on this case")

      assert has_element?(
               lv,
               "#credit-handle-form .text-error",
               "is already credited on this case"
             )

      refute has_element?(lv, "#flash-error")
    end

    # The account list is the User read policy's answer: a supporter sees
    # themselves and nobody else.
    test "a supporter's credit picker lists only the accounts they may see", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      assert has_element?(lv, ~s{#credit-user-form input[value="#{supporter.id}"]})
      refute has_element?(lv, ~s{#credit-user-form input[value="#{poc.id}"]})
      assert has_element?(lv, "#credit-handle-form")
    end

    test "the credit picker narrows the accounts by name or handle", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("creditable_octocat")
      other = Fixtures.register_user("someone_else")
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      lv
      |> form("#credit-user-form", %{
        "query" => "OCTOCAT",
        "credit_account" => %{"credit_types" => ["finder"]}
      })
      |> render_change()

      assert has_element?(lv, ~s{#credit-user-form input[value="#{member.id}"]})
      refute has_element?(lv, ~s{#credit-user-form input[value="#{other.id}"]})
      assert has_element?(lv, ~s{#credit-user-form input[value=finder][checked]})
    end

    test "a proposed credit carries its handles", %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}/propose")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "name" => "Octo Cat",
          "credit_types" => ["", "finder"],
          "github_username" => "octocat"
        }
      })
      |> render_submit()

      assert [proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert proposal.operation == :insert

      assert proposal.proposed_value["value"]["handles"] == [
               %{"strategy" => "github", "username" => "octocat"}
             ]

      assert render(lv) =~ "github/octocat"

      # Accepting it links the account that holds the handle.
      octocat = Fixtures.register_user("octocat")
      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert [%{user_id: user_id, name: "Octo Cat"}] =
               Cases.list_case_credits!(actor: poc, query: [filter: [case_id: case_record.id]])

      assert user_id == octocat.id
    end

    test "the credit picker confirms a handle at its provider", %{conn: conn, poc: poc} do
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      GitHubApi.stub(fn conn ->
        case conn.request_path |> Path.basename() |> String.downcase() do
          "octocat" -> Req.Test.json(conn, %{"login" => "octocat", "name" => "The Octocat"})
          _unknown -> Plug.Conn.send_resp(conn, 404, "{}")
        end
      end)

      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      lv |> element("button[phx-value-type=credit]", "Add credit") |> render_click()

      unknown = %{"strategy" => "github", "username" => "nobody", "credit_types" => ["finder"]}
      html = lv |> form("#credit-handle-form", %{"credit" => unknown}) |> render_submit()
      assert html =~ "nobody is not a GitHub account"

      known = %{"strategy" => "github", "username" => "OctoCat", "credit_types" => ["finder"]}
      lv |> form("#credit-handle-form", %{"credit" => known}) |> render_submit()

      html = render(lv)
      assert html =~ "The Octocat"
      assert html =~ "github/octocat"
    end

    test "refreshing a credit re-copies the account's preference", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("refreshed_member")
      case_record = Fixtures.open_case(poc)

      credit =
        Cases.add_case_credit!(
          %{
            case_id: case_record.id,
            user_id: member.id,
            name: "Old Spelling",
            credit_types: [:finder]
          },
          actor: poc
        )

      Varsel.Accounts.set_user_credit!(
        member,
        %{credit_name: "Mem Ber", credit_organization: "EEF"},
        actor: member
      )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")
      assert html =~ "Old Spelling"

      lv
      |> element(~s{button[phx-click=refresh_credit][phx-value-id="#{credit.id}"]})
      |> render_click()

      assert render(lv) =~ "Mem Ber / EEF"
    end

    test "editing a credit shows its handles and keeps them without a lookup", %{
      conn: conn,
      poc: poc
    } do
      GitHubApi.stub(fn conn -> Plug.Conn.send_resp(conn, 404, "{}") end)

      member = Fixtures.register_user("handled_member")
      case_record = Fixtures.open_case(poc)

      credit =
        Cases.add_case_credit!(
          %{case_id: case_record.id, user_id: member.id, credit_types: [:finder]},
          actor: poc
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element(~s{button[phx-click=edit_child][phx-value-type=credit][phx-value-id="#{credit.id}"]})
      |> render_click()

      assert has_element?(
               lv,
               ~s{#child-form input[name="child[github_username]"][value="handled_member"]}
             )

      lv
      |> form("#child-form", %{
        "child" => %{"name" => "Han Dled", "github_username" => "handled_member"}
      })
      |> render_submit()

      edited = Ash.get!(Cases.CaseCredit, credit.id, authorize?: false)
      assert edited.name == "Han Dled"
      assert Enum.map(edited.handles, &to_string(&1.username)) == ["handled_member"]
      assert render(lv) =~ "Han Dled"
    end

    test "editing a credit keeps typed and cleared usernames across validation", %{
      conn: conn,
      poc: poc
    } do
      member = Fixtures.register_user("stored_member")
      case_record = Fixtures.open_case(poc)

      credit =
        Cases.add_case_credit!(
          %{case_id: case_record.id, user_id: member.id, credit_types: [:finder]},
          actor: poc
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/edit")

      lv
      |> element(~s{button[phx-click=edit_child][phx-value-type=credit][phx-value-id="#{credit.id}"]})
      |> render_click()

      github_input = ~s{#child-form input[name="child[github_username]"]}
      assert has_element?(lv, ~s{#{github_input}[value="stored_member"]})

      lv
      |> form("#child-form", %{"child" => %{"github_username" => "typed_member"}})
      |> render_change()

      assert has_element?(lv, ~s{#{github_input}[value="typed_member"]})

      lv
      |> form("#child-form", %{"child" => %{"github_username" => ""}})
      |> render_change()

      assert has_element?(lv, github_input)
      refute has_element?(lv, ~s{#{github_input}[value]:not([value=""])})

      # Changing another field submits the username as it is rendered.
      lv
      |> form("#child-form", %{"child" => %{"name" => "Renamed"}})
      |> render_change()

      assert has_element?(lv, github_input)
      refute has_element?(lv, ~s{#{github_input}[value]:not([value=""])})
    end

    test "the rail shows the newest comments and links to the tab that holds them", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      Cases.post_case_comment!(
        %{case_id: case_record.id, body: "UNIQUEBODY"},
        actor: poc
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, "#recent-comments", "UNIQUEBODY")
      assert render(lv) =~ "wrote a comment"
      assert has_element?(lv, ~s(a[href="/cases/#{case_record.id}/comments"]))

      # Comments are written on their own tab.
      refute has_element?(lv, "form[phx-submit=post_comment]")
    end

    test "the rail holds the five newest comments and folds a long one", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      comments =
        for n <- 1..6 do
          Cases.post_case_comment!(
            %{case_id: case_record.id, body: "comment #{n}" <> String.duplicate(" word", n * 20)},
            actor: poc
          )
        end

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      [oldest | shown] = comments
      [short | _] = shown

      refute has_element?(lv, "#rail-comment-#{oldest.id}")
      assert Enum.all?(shown, &has_element?(lv, "#rail-comment-#{&1.id}"))
      refute has_element?(lv, "#rail-comment-#{short.id}-toggle")
      assert has_element?(lv, "#rail-comment-#{List.last(shown).id}-toggle", "Show more")
    end

    test "the activity rail collapses a run by one author into one line", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      for body <- ["one", "two", "three"] do
        Cases.post_case_comment!(%{case_id: case_record.id, body: body}, actor: poc)
      end

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      html = render(lv)

      assert html =~ "wrote 3 comments"
      refute html =~ "wrote a comment"
    end

    test "accepts a proposal from the review panel", %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc, %{title: "Old title"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.create_case_proposal!(
          %{
            case_id: case_record.id,
            target: :case,
            operation: :set,
            field_name: "title",
            proposed_value: %{"value" => "Proposed title"},
            reasoning: "clearer"
          },
          actor: supporter
        )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert html =~ "case.title"
      assert html =~ "Proposed title"

      lv
      |> form("#resolve-#{proposal.id}")
      |> render_submit(%{"decision" => "accept", "resolution_note" => "makes sense"})

      assert Ash.get!(Case, case_record.id, authorize?: false).title == "Proposed title"
      assert Ash.get!(Cases.Proposal, proposal.id, authorize?: false).state == :accepted

      # Resolved proposals leave the inline card and the rail queue for the
      # collapsed disclosure at the bottom of the center column.
      html = render(lv)
      assert html =~ "No open suggestions."
      assert html =~ "Resolved suggestions (1)"
      assert [before_resolved, _rest] = String.split(html, "Resolved suggestions (1)", parts: 2)
      refute before_resolved =~ "set case.title"
    end

    test "an unassigned supporter cannot open the case", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)

      conn = log_in(conn, supporter)

      assert_error_sent(404, fn -> get(conn, ~p"/cases/#{case_record.id}") end)
    end

    test "an open suggestion renders inline in its owning section card, and the rail Jump link anchors to it",
         %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc, %{title: "Old title"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.create_case_proposal!(
          %{
            case_id: case_record.id,
            target: :case,
            operation: :set,
            field_name: "title",
            proposed_value: %{"value" => "Proposed title"},
            reasoning: "clearer"
          },
          actor: supporter
        )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # The card sits inside the Summary section, carries a stable id, and
      # shows the mono field chip + author + diff — not a bottom aggregate.
      [_before, after_summary_heading] = String.split(html, ">Summary<", parts: 2)
      assert after_summary_heading =~ ~s(id="suggestion-#{proposal.id}")
      assert after_summary_heading =~ "case.title"
      assert after_summary_heading =~ supporter.name
      assert after_summary_heading =~ "Old title"
      assert after_summary_heading =~ "Proposed title"

      # The rail's compact queue row jumps straight to the inline card.
      assert html =~ ~s(href="#suggestion-#{proposal.id}")
      assert html =~ "Jump"

      # Decline's note input stays hidden until the Decline button is
      # clicked (a client-side JS.show/hide toggle) — it is not a
      # permanently visible input.
      assert lv
             |> element(~s{#resolve-#{proposal.id} input[name="resolution_note"]})
             |> render() =~ "hidden"
    end

    test "affected-package suggestions render in the Affected section without suggest mode, once",
         %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.create_case_proposal!(
          %{
            case_id: case_record.id,
            target: :affected_package,
            operation: :insert,
            proposed_value: %{"value" => %{"vendor" => "acme", "product" => "acme_lib"}},
            reasoning: "acme_lib is affected too"
          },
          actor: supporter
        )

      # An :insert proposal has no package card to live in, yet its suggestion
      # card must show in the Affected section even outside suggest mode.
      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      [_before, affected_section] = String.split(html, ~s(<div id="affected">), parts: 2)
      assert affected_section =~ ~s(id="suggestion-#{proposal.id}")

      # With several package cards the suggestion renders once at section
      # level, not repeated inside every card.
      Fixtures.add_affected_package(poc, case_record)
      Fixtures.add_affected_package(poc, case_record, %{product: "other_lib"})

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert length(String.split(html, ~s(id="suggestion-#{proposal.id}"))) == 2
    end

    test "a one-word change to a long text renders as a merged inline word diff, not stacked blocks",
         %{conn: conn, poc: poc, supporter: supporter} do
      old_description =
        "Bandit's HTTP/1 parser accepted chunk extensions containing bare CR characters, " <>
          "allowing a malformed request body to be read differently by Bandit and by upstream proxies."

      new_description = String.replace(old_description, "malformed", "crafted")

      case_record = Fixtures.open_case(poc, %{description_md: old_description})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :case,
          operation: :set,
          field_name: "description_md",
          proposed_value: %{"value" => new_description}
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # The changed word appears as adjacent del/ins spans...
      assert html =~ ~s(line-through decoration-error/45">malformed</span>)
      assert html =~ ~s(bg-success/15 text-success">crafted</span>)

      # ...and the unchanged tail renders once in the merged body — not
      # duplicated across a red block and a green block. (It appears a
      # second time on the page only as the section's own field value.)
      unchanged_tail = "request body to be read differently by Bandit and by upstream proxies."

      suggestion_html =
        html |> String.split(~s(class="rounded-md border border-base-300)) |> Enum.at(1)

      assert length(String.split(suggestion_html, unchanged_tail)) == 2
    end

    test "runs of untouched paragraphs collapse behind a fold row, revealed client-side", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      old_description =
        Enum.join(
          [
            "First paragraph has a typo in it.",
            "Second paragraph stays exactly the same across both versions.",
            "Third paragraph also stays identical, word for word, untouched.",
            "Last paragraph also has a typo right here."
          ],
          "\n\n"
        )

      new_description =
        old_description
        |> String.replace("has a typo in it", "has a typoo in it")
        |> String.replace("typo right here", "typoo right here")

      case_record = Fixtures.open_case(poc, %{description_md: old_description})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :case,
          operation: :set,
          field_name: "description_md",
          proposed_value: %{"value" => new_description}
        },
        actor: supporter
      )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # Both changed paragraphs render in full with their word diffs.
      assert html =~ ~s(>typo</span>)
      assert html =~ ~s(>typoo</span>)

      # The two untouched middle paragraphs sit behind one fold row; the
      # content is already in the DOM (client-side JS.toggle, no round
      # trip) but hidden.
      assert html =~ "2 unchanged paragraphs"

      fold_content = lv |> element(~s{[id^="fold-"][id$="-content"]}) |> render()
      assert fold_content =~ "hidden"
      assert fold_content =~ "Second paragraph stays exactly the same"
      assert fold_content =~ "Third paragraph also stays identical"
    end

    test "a CVSS vector suggestion stays stacked but emphasizes the changed metric", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      old_vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:L/VA:N/SC:N/SI:N/SA:N"
      new_vector = String.replace(old_vector, "AV:N", "AV:L")

      case_record = Fixtures.open_case(poc)
      metric = Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: old_vector}, actor: poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :metric,
          target_id: metric.id,
          operation: :set,
          field_name: "cvss_v4",
          proposed_value: %{"value" => new_vector}
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # Still the stacked rows (whole-row tints), not a merged body...
      assert html =~ "line-through decoration-error/40"

      # ...with the one changed metric emphasized inside each row.
      assert html =~ ~s(bg-error/25">AV:N</span>)
      assert html =~ ~s(bg-success/25">AV:L</span>)

      # The change is also spelled out in words.
      assert [change] =
               html
               |> LazyHTML.from_document()
               |> LazyHTML.query(~s{[id^="suggestion-"] li})
               |> Enum.map(fn li ->
                 li |> LazyHTML.query("span") |> Enum.map(&LazyHTML.text/1)
               end)

      assert change == ["Exploitability ·", "Attack Vector", "Network", "→", "Local"]
    end

    test "a score's metrics read in words under its vector", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      vector = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
      metric = Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: vector}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, "#metric-#{metric.id}-breakdown dd", "Present")

      assert has_element?(
               lv,
               ~s{#severity-row-#{metric.id} button[aria-controls="metric-#{metric.id}-breakdown"]}
             )
    end

    test "a suggestion's reply thread is collapsed behind its reply count", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Old title"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      proposal =
        Cases.create_case_proposal!(
          %{
            case_id: case_record.id,
            target: :case,
            operation: :set,
            field_name: "title",
            proposed_value: %{"value" => "Proposed title"}
          },
          actor: supporter
        )

      Cases.post_case_comment!(
        %{case_id: case_record.id, proposal_id: proposal.id, body: "sounds reasonable"},
        actor: poc
      )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      # The thread renders collapsed (a client-side toggle, not a server
      # round trip) behind the reply count.
      assert html =~ "1 reply"
      assert lv |> element("#suggestion-#{proposal.id}-thread.hidden") |> has_element?()
      assert lv |> element("#suggestion-#{proposal.id}-thread") |> render() =~ "sounds reasonable"
    end

    test "People lists real assignment rows with their case role, avatar first", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      # Opening the case assigns the POC who opened it.
      case_record = Fixtures.open_case(poc)

      supporter_assignment =
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      [poc_assignment] = case_record |> assignments(poc) |> Enum.filter(&(&1.user_id == poc.id))

      for assignment <- [poc_assignment, supporter_assignment] do
        assert has_element?(
                 lv,
                 "#assignment-role-form-#{assignment.id} option[selected]",
                 "Coordinator"
               )
      end

      assert html =~ poc.name
      assert html =~ supporter.name

      # A user's global role is POC-or-self: the supporter sees their own.
      assert has_element?(lv, "#person-global-role-#{supporter_assignment.id}", "Supporter")
      refute has_element?(lv, "#person-global-role-#{poc_assignment.id}")

      {:ok, poc_lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(poc_lv, "#person-global-role-#{poc_assignment.id}", "POC")
      assert has_element?(poc_lv, "#person-global-role-#{supporter_assignment.id}", "Supporter")
    end
  end

  describe "adding someone to a case" do
    setup do
      Req.Test.stub(HexPm, fn conn ->
        case conn.path_info do
          ["api", "users", "alice", "contact"] ->
            Req.Test.json(conn, %{
              "username" => "alice",
              "name" => "alice",
              "email" => "alice@example.com"
            })

          _unknown ->
            Plug.Conn.send_resp(conn, 404, "{}")
        end
      end)

      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      GitHubApi.stub(fn conn ->
        case conn.request_path |> Path.basename() |> URI.decode() |> String.downcase() do
          "octocat" ->
            Req.Test.json(conn, %{"login" => "octocat", "email" => "octocat@example.com"})

          "hermit" ->
            Req.Test.json(conn, %{"login" => "hermit", "email" => nil})

          _unknown ->
            Plug.Conn.send_resp(conn, 404, "{}")
        end
      end)

      :ok
    end

    defp open_picker(conn, user, case_record) do
      {:ok, lv, _html} = conn |> log_in(user) |> live(~p"/cases/#{case_record.id}")
      render_click(lv, "open_people_picker")
      lv
    end

    defp grant(lv, params) do
      lv |> form("#grant-access-form", grant: params) |> render_submit()
    end

    test "a POC picks from the user list", %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      assert lv |> element("#people-picker-modal") |> render() =~ supporter.name

      lv
      |> form("#assign-user-form", %{"user_id" => supporter.id})
      |> render_submit()

      assert render(lv) =~ supporter.name
      assert [_poc_assignment, _supporter] = assignments(case_record, poc)
    end

    test "a POC picks someone with an account in a case role", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("case_live_picked_maintainer")
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      lv
      |> form("#assign-user-form", %{"user_id" => member.id, "role" => "maintainer"})
      |> render_submit()

      assert [%{role: :maintainer}] =
               case_record |> assignments(poc) |> Enum.filter(&(&1.user_id == member.id))

      assert render(lv) =~ member.name
    end

    # Role first, then name, so the people usually picked lead the list; the
    # ones already on the case are not offered again.
    test "the user list leads with the roles and leaves out the assigned", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      aaron = Fixtures.register_user("aaron_member")
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      ids =
        lv
        |> element("#assignee-picker")
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query("input[name=user_id]")
        |> LazyHTML.attribute("value")

      refute poc.id in ids
      assert [supporter.id, aaron.id] == Enum.filter(ids, &(&1 in [supporter.id, aaron.id]))
    end

    test "the user list narrows to the typed name or handle", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      hexer = Fixtures.sign_in_with_hex("search_hexer", System.unique_integer([:positive]))
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      lv |> form("#assign-user-form", %{"query" => "search_HEX"}) |> render_change()

      assert has_element?(lv, ~s{#assignee-picker input[name=user_id][value="#{hexer.id}"]})
      refute has_element?(lv, ~s{#assignee-picker input[name=user_id][value="#{supporter.id}"]})
      assert lv |> element("#assignee-picker") |> render() =~ "hex/search_hexer"

      lv |> form("#assign-user-form", %{"query" => "nobody_at_all"}) |> render_change()

      assert lv |> element("#assignee-picker") |> render() =~ "No account matches."
    end

    test "a supporter never sees the user list", %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      lv = open_picker(conn, supporter, case_record)
      modal = lv |> element("#people-picker-modal") |> render()

      refute modal =~ "Someone with an account"
      assert modal =~ "Someone by their handle"
    end

    test "a GitHub handle with an account here is assigned outright", %{conn: conn, poc: poc} do
      invitee = Fixtures.register_user("octocat")
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{"strategy" => "github", "username" => "octocat"})

      assert case_record |> assignments(poc) |> Enum.any?(&(&1.user_id == invitee.id))
    end

    test "a GitHub handle with no account here becomes an invite", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{"strategy" => "github", "username" => "octocat"})

      assert render(lv) =~ "github/octocat"
      assert [invite] = Cases.list_case_invites!(actor: poc)
      assert to_string(invite.username) == "octocat"
    end

    test "an assigned supporter adds someone by handle", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      lv |> element("button[phx-click='open_people_picker']") |> render_click()

      refute has_element?(lv, "#assign-user-form")

      grant(lv, %{"strategy" => "github", "username" => "octocat"})

      assert render(lv) =~ "github/octocat"
      assert [invite] = Cases.list_case_invites!(actor: poc)
      assert to_string(invite.username) == "octocat"
    end

    test "a hex.pm handle becomes an invite", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{"strategy" => "hex", "username" => "alice"})

      assert render(lv) =~ "hex/alice"
    end

    test "the invite shows its email status, and the address to a POC", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{"strategy" => "github", "username" => "octocat"})

      html = render(lv)
      assert html =~ "email queued"
      assert html =~ "octocat@example.com"
    end

    test "an open case page drops the address when hex.pm erases the account", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      Cases.invite_to_case!(%{case_id: case_record.id, strategy: :hex, username: "alice"},
        actor: poc
      )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert html =~ "alice@example.com"

      assert build_conn()
             |> put_req_header("content-type", "application/json")
             |> put_req_header(
               "authorization",
               "Bearer #{HexServiceTokenFixture.sign(url(~p"/api/hex/erasures"))}"
             )
             |> post(~p"/api/hex/erasures", %{"username" => "alice"})
             |> response(204)

      html = render(lv)
      refute html =~ "alice@example.com"
      assert html =~ "address erased"
    end

    test "a supporter sees the status but not the address", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.invite_to_case!(
        %{case_id: case_record.id, strategy: :github, username: "octocat"},
        actor: poc
      )

      {:ok, _lv, html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "email queued"
      refute html =~ "octocat@example.com"
    end

    test "a missing address is reported on the email field, and the inviter can give one", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      html = grant(lv, %{"strategy" => "github", "username" => "hermit"})

      assert lv |> element("#grant-access-form") |> render() =~ "GitHub lists no address"
      assert html =~ "GitHub lists no address"
      assert Cases.list_case_invites!(actor: poc) == []

      grant(lv, %{"strategy" => "github", "username" => "hermit", "email" => "hermit@example.org"})

      assert render(lv) =~ "hermit@example.org"
    end

    test "the inviter can skip the email when the account lists no address", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{"strategy" => "github", "username" => "hermit", "skip_email" => "true"})

      assert render(lv) =~ "no email, skipped"
    end

    test "the inviter can name the person a maintainer", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{
        "strategy" => "github",
        "username" => "hermit",
        "skip_email" => "true",
        "role" => "maintainer"
      })

      assert [%{id: id, role: :maintainer}] = Cases.list_case_invites!(actor: poc)
      assert has_element?(lv, "#invite-role-#{id}", "Maintainer")
    end

    test "the inviter can name the person a coordinator", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      grant(lv, %{
        "strategy" => "github",
        "username" => "hermit",
        "skip_email" => "true",
        "role" => "coordinator"
      })

      assert [%{id: id, role: :coordinator}] = Cases.list_case_invites!(actor: poc)
      assert has_element?(lv, "#invite-role-#{id}", "Coordinator")
    end

    test "a POC changes someone's case role", %{conn: conn, poc: poc} do
      member = Fixtures.register_user("case_live_role_member")
      case_record = Fixtures.open_case(poc)

      assignment =
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: member.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      lv
      |> form("#assignment-role-form-#{assignment.id}", %{"role" => "maintainer"})
      |> render_change()

      assert [%{role: :maintainer}] =
               case_record |> assignments(poc) |> Enum.filter(&(&1.user_id == member.id))

      assert has_element?(
               lv,
               "#assignment-role-form-#{assignment.id} option[selected]",
               "Maintainer"
             )
    end

    test "someone with no role sees each person's case role but cannot change it", %{
      conn: conn,
      poc: poc
    } do
      member = Fixtures.register_user("case_live_role_observer")
      case_record = Fixtures.open_case(poc)

      assignment =
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: member.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(member) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, "#assignment-role-#{assignment.id}", "Observer")
      refute has_element?(lv, "#assignment-role-form-#{assignment.id}")
    end

    test "an unknown handle is reported on the username field, and nothing is added", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      lv = open_picker(conn, poc, case_record)

      html = grant(lv, %{"strategy" => "github", "username" => "ghost"})

      assert html =~ "is not a GitHub account"
      assert lv |> element("#grant-access-form") |> render() =~ "is not a GitHub account"
      assert Cases.list_case_invites!(actor: poc) == []
    end

    test "an invite can be withdrawn again", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      invite =
        Cases.invite_to_case!(
          %{case_id: case_record.id, strategy: :github, username: "octocat"},
          actor: poc
        )

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert html =~ "github/octocat"

      render_click(lv, "withdraw_invite", %{"id" => invite.id})

      refute render(lv) =~ "github/octocat"
      assert Cases.list_case_invites!(actor: poc) == []
    end

    test "someone with no role sees the people panel but cannot add", %{conn: conn, poc: poc} do
      collaborator = Fixtures.register_user("case_live_collaborator")
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: collaborator.id}, actor: poc)

      {:ok, lv, html} = conn |> log_in(collaborator) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "People"
      refute lv |> element("button[phx-click='open_people_picker']") |> has_element?()
    end
  end

  defp assignments(case_record, actor) do
    case_record
    |> Ash.load!([:assignments], actor: actor)
    |> Map.fetch!(:assignments)
  end

  describe "a catalog suggestion" do
    defp suggestion_card_html(html) do
      [card] = Regex.run(~r/<div id="suggestion-[^"]*".{0,1200}/s, html)
      card
    end

    test "names the CWE it proposes, not just its id", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      Fixtures.seed_weakness(79, "Cross-site Scripting")
      case_record = Fixtures.open_case(poc, %{title: "CWE suggestion case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :weakness,
          operation: :insert,
          proposed_value: %{"value" => %{"cwe_id" => 79}}
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "CWE-79"
      assert html =~ "Cross-site Scripting"
      assert html =~ "https://cwe.mitre.org/data/definitions/79.html"
    end

    test "names the CAPEC it proposes", %{conn: conn, poc: poc, supporter: supporter} do
      Fixtures.seed_attack_pattern(66, "SQL Injection")
      case_record = Fixtures.open_case(poc, %{title: "CAPEC suggestion case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :impact,
          operation: :insert,
          proposed_value: %{"value" => %{"capec_id" => 66}}
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "CAPEC-66"
      assert html =~ "SQL Injection"
    end

    test "names the CAPEC a removal targets", %{conn: conn, poc: poc, supporter: supporter} do
      Fixtures.seed_attack_pattern(63, "Cross-Site Scripting (XSS)")
      case_record = Fixtures.open_case(poc, %{title: "CAPEC removal case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      impact =
        Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 63}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :impact,
          target_id: impact.id,
          operation: :delete
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      card = suggestion_card_html(html)
      assert card =~ "CAPEC-63"
      assert card =~ "Cross-Site Scripting (XSS)"
      assert card =~ "line-through"
    end

    test "names the reference a removal targets", %{conn: conn, poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc, %{title: "Reference removal case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      reference =
        Cases.add_case_reference!(
          %{case_id: case_record.id, url: "https://example.com/retracted"},
          actor: poc
        )

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :reference,
          target_id: reference.id,
          operation: :delete
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert suggestion_card_html(html) =~ "https://example.com/retracted"
    end

    test "still names an id the catalog does not have", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Unknown CWE case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :weakness,
          operation: :insert,
          proposed_value: %{"value" => %{"cwe_id" => 4_040_404}}
        },
        actor: supporter
      )

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "CWE-4040404"
      assert html =~ "(not in catalog)"
    end
  end

  describe "accepting a whole section" do
    defp set_proposal(case_record, actor, field, value) do
      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :case,
          operation: :set,
          field_name: field,
          proposed_value: %{"value" => value}
        },
        actor: actor
      )
    end

    defp insert_reference(case_record, actor, url) do
      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :reference,
          operation: :insert,
          proposed_value: %{"value" => %{"url" => url}}
        },
        actor: actor
      )
    end

    test "accepts every suggestion in the section it names", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Bulk case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      set_proposal(case_record, supporter, "title", "Bulk title")
      set_proposal(case_record, supporter, "description_md", "Bulk description")
      # A different section, which the button must leave alone.
      reference = insert_reference(case_record, supporter, "https://example.com/a")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      html =
        lv
        |> element(~s{button[phx-value-section="summary"]}, "Accept all")
        |> render_click()

      assert html =~ "Accepted 2 suggestions."

      reloaded = Ash.get!(Case, case_record.id, authorize?: false)
      assert reloaded.title == "Bulk title"
      assert reloaded.description_md == "Bulk description"

      assert Ash.get!(Cases.Proposal, reference.id, authorize?: false).state == :open
    end

    test "stands down when two suggestions change the same field", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Competing case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      set_proposal(case_record, supporter, "title", "One title")
      set_proposal(case_record, supporter, "title", "Another title")

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "Two suggestions change the same field"
      assert lv |> element(~s{button[phx-value-section="summary"][disabled]}) |> has_element?()
    end

    test "stands down when a removal would settle the rest", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Removal case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      reference =
        Cases.add_case_reference!(
          %{case_id: case_record.id, url: "https://example.com/old"},
          actor: poc
        )

      Cases.create_case_proposal!(
        %{
          case_id: case_record.id,
          target: :reference,
          target_id: reference.id,
          operation: :delete
        },
        actor: supporter
      )

      insert_reference(case_record, supporter, "https://example.com/new")

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert html =~ "A removal here would settle the rest"
      assert lv |> element(~s{button[phx-value-section="references"][disabled]}) |> has_element?()
    end

    test "is not offered for a lone suggestion", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Single case"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      set_proposal(case_record, supporter, "title", "Only title")

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute html =~ "Accept all"
    end
  end

  describe "propose mode" do
    test "a frozen case forces suggest mode; edits become proposals", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Frozen case"})

      case_record =
        Cases.edit_case!(case_record, %{date_public: ~U[2026-11-01 09:30:15Z]}, actor: poc)

      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)

      {:ok, lv, html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      # Suggesting is forced on the frozen case; nothing is being edited yet.
      assert has_element?(lv, "#suggest-toggle input[checked]")
      refute html =~ "case-content-form"

      html =
        lv
        |> element(~s{button[phx-click=edit_section][phx-value-section=summary]})
        |> render_click()

      assert html =~ "your edits become proposals"
      assert html =~ "Suggest changes"

      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Better frozen title"}})
      |> render_submit(%{"reasoning" => "clearer title"})

      # The case itself is untouched; the change became a proposal. The
      # untouched date public, rendered without its zone, proposes nothing.
      assert Ash.get!(Case, case_record.id, authorize?: false).title == "Frozen case"

      assert [proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert proposal.field_name == "title"
      assert proposal.proposed_value == %{"value" => "Better frozen title"}
      assert proposal.reasoning == "clearer title"

      # The suggestion card renders as an old → new diff, not a JSON blob.
      html = render(lv)
      assert html =~ "Created 1 proposal(s)."
      assert html =~ "line-through decoration-error/40"
      assert html =~ "Better frozen title"
    end

    test "the suggest toggle sits in the rail and, for small screens, above the content", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Toggle case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute has_element?(lv, "#suggest-toggle input[checked]")
      refute has_element?(lv, "#suggest-toggle-mobile input[checked]")

      lv |> element("#suggest-toggle-mobile input") |> render_click()

      assert has_element?(lv, "#suggest-toggle input[checked]")
      assert has_element?(lv, "#suggest-toggle-mobile input[checked]")
    end

    test "a frozen case locks the suggest toggle on", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Locked toggle"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      Cases.approve_case!(case_record, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, "#suggest-toggle input[checked][disabled]")
    end

    test "a POC edits an approved case directly", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Approved case"})
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, "#suggest-toggle input:not([checked])")

      lv
      |> element(~s{button[phx-click=edit_section][phx-value-section=summary]})
      |> render_click()

      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Corrected after approval"}})
      |> render_submit()

      assert render(lv) =~ "Corrected after approval"

      reloaded = Ash.get!(Case, case_record.id, authorize?: false)
      assert reloaded.title == "Corrected after approval"
      assert reloaded.state == :approved
    end

    test "open proposals show as accepted; untouched values propose nothing, edits counter", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Stored title"})

      open =
        Cases.create_case_proposal!(
          %{
            case_id: case_record.id,
            target: :case,
            operation: :set,
            field_name: "title",
            proposed_value: %{"value" => "Proposed title"}
          },
          actor: poc
        )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/propose")

      # The form carries the projected (proposed) value.
      assert lv |> element("#case-content-form input[name=\"form[title]\"]") |> render() =~
               "Proposed title"

      # Submitting untouched proposes nothing.
      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Proposed title"}})
      |> render_submit()

      assert render(lv) =~ "No changes to propose."

      # Changing the projected value files a counter-proposal.
      lv
      |> form("#case-content-form", %{"form" => %{"title" => "Counter title"}})
      |> render_submit()

      proposals = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert [counter] = Enum.reject(proposals, &(&1.id == open.id))
      assert counter.proposed_value == %{"value" => "Counter title"}
      assert counter.parent_proposal_id == open.id
      assert render(lv) =~ "Created 1 proposal(s)."
    end

    test "the preset modal files a preset :insert proposal", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/propose")

      lv |> element("button[phx-value-type=package_gleam]", "Gleam") |> render_click()

      fix_sha = String.duplicate("b", 40)

      lv |> element("button[phx-click=add_program_file]") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{
          "fixed_commits" => fix_sha,
          "program_files" => %{
            "0" => %{"path" => "compiler-core/src/docs.rs", "modules" => "compiler-core"}
          }
        }
      })
      |> render_submit(%{"reasoning" => "gleam is affected"})

      # No row is created; the preset travels in the proposal payload.
      assert Ash.load!(case_record, [:affected_packages], authorize?: false).affected_packages ==
               []

      assert [proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert proposal.operation == :insert
      assert proposal.target == :affected_package

      assert proposal.proposed_value == %{
               "value" => %{
                 "preset" => "gleam",
                 "fixed_commits" => [fix_sha],
                 "program_files" => [
                   %{
                     "path" => "compiler-core/src/docs.rs",
                     "modules" => ["compiler-core"],
                     "routines" => []
                   }
                 ]
               }
             }

      # The phantom row shows the preset's constants.
      html = render(lv)
      assert html =~ "Gleam / Gleam"
      assert html =~ "proposed"
    end

    test "the since-creation checkbox travels expanded in the proposal payload", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/propose")

      lv |> element("button[phx-value-type=package_otp]", "Erlang/OTP") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{"applications" => "ssh", "affected_since_creation" => "true"}
      })
      |> render_submit(%{"reasoning" => "present since the initial import"})

      assert [proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)

      assert proposal.proposed_value["value"]["introduced_commit"] ==
               Preset.otp_root_commit()

      refute Map.has_key?(proposal.proposed_value["value"], "affected_since_creation")

      assert render(lv) =~ "Erlang / OTP"
    end

    test "the modal proposes inserts and edits; removals become delete proposals", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/propose")

      # Propose adding a reference: no row is created, an :insert proposal is.
      lv |> element("button[phx-value-type=reference]", "Add reference") |> render_click()

      lv
      |> form("#child-form", %{
        "child" => %{"url" => "https://example.com/advisory", "tags" => ["vendor-advisory"]}
      })
      |> render_submit(%{"reasoning" => "found the advisory"})

      assert Ash.load!(case_record, [:references], authorize?: false).references == []

      assert [insert_proposal] = Cases.list_open_case_proposals!(case_record.id, actor: poc)
      assert insert_proposal.operation == :insert
      assert insert_proposal.target == :reference
      assert insert_proposal.proposed_value["value"]["url"] == "https://example.com/advisory"

      # The phantom row renders with a proposed badge.
      html = render(lv)
      assert html =~ "https://example.com/advisory"
      assert html =~ "proposed"

      # Propose editing the package: only the changed field becomes a proposal.
      lv
      |> element(~s{button[phx-value-type=package][phx-value-id="#{package.id}"]}, "Edit")
      |> render_click()

      lv
      |> form("#child-form", %{"child" => %{"vendor" => "someone-else", "product" => "acme_lib"}})
      |> render_submit()

      assert Ash.get!(Cases.AffectedPackage, package.id, authorize?: false).vendor == "acme"

      set_proposals =
        case_record.id
        |> Cases.list_open_case_proposals!(actor: poc)
        |> Enum.filter(&(&1.operation == :set))

      assert [set_proposal] = set_proposals
      assert set_proposal.target == :affected_package
      assert set_proposal.target_id == package.id
      assert set_proposal.field_name == "vendor"
      assert set_proposal.proposed_value == %{"value" => "someone-else"}

      # Propose removal files a :delete proposal instead of destroying.
      lv
      |> element(
        ~s{button[phx-value-type=package][phx-value-id="#{package.id}"]},
        "Propose removal"
      )
      |> render_click()

      assert Cases.AffectedPackage |> Ash.get(package.id, authorize?: false) |> elem(0) == :ok

      deletes =
        case_record.id
        |> Cases.list_open_case_proposals!(actor: poc)
        |> Enum.filter(&(&1.operation == :delete))

      assert [delete_proposal] = deletes
      assert delete_proposal.target_id == package.id

      # The package now renders as removal-proposed.
      assert render(lv) =~ "removal proposed"
    end
  end

  describe "the public CVE page link" do
    test "a published record links to its public page", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      cve_id = "CVE-#{year}-55557"
      cve_record = Fixtures.published_cve_record(cve_id, "Published title")
      case_record = Fixtures.open_case(poc, %{title: "Amendment"})

      Varsel.Repo.query!(
        "UPDATE cases SET cve_record_id = $1 WHERE id = $2",
        [Ecto.UUID.dump!(cve_record.id), Ecto.UUID.dump!(case_record.id)]
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert has_element?(lv, ~s(p.page-header-eyebrow a[href="/cves/#{cve_id}.html"]), cve_id)
    end

    test "a reserved record offers no link, since the public page would 404", %{
      conn: conn,
      poc: poc
    } do
      year = Date.utc_today().year
      cve_record = Fixtures.reserved_cve_record("CVE-#{year}-55558")
      case_record = Fixtures.open_case(poc, %{title: "Not yet published"})
      Cases.assign_case_cve_id!(case_record, %{cve_record_id: cve_record.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert lv |> element("p.page-header-eyebrow") |> render() =~ "CVE-#{year}-55558"
      refute has_element?(lv, ~s(p.page-header-eyebrow a[href^="/cves/"]))
    end

    test "a case with no CVE ID offers no link", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute has_element?(lv, ~s(p.page-header-eyebrow a[href^="/cves/"]))
    end
  end

  describe "attached reports" do
    setup %{poc: poc} do
      reporter = Fixtures.register_user("case_report_reporter")

      case_record =
        Cases.submit_vulnerability_report!(
          %{
            report_json: %{"package" => "acme_lib"},
            summary: "acme_lib leaks secrets",
            confirms_criteria: true,
            confirms_in_scope: true
          },
          actor: reporter,
          load: [:vulnerability_reports]
        )

      [report] = case_record.vulnerability_reports
      Cases.accept_case!(case_record, actor: poc)
      %{report: report, case_id: case_record.id}
    end

    test "the workspace links a Reports tab that lists the attached reports", %{
      conn: conn,
      poc: poc,
      report: report,
      case_id: case_id
    } do
      conn = log_in(conn, poc)
      {:ok, workspace, _html} = live(conn, ~p"/cases/#{case_id}")

      refute has_element?(workspace, "#case-report-#{report.id}")
      assert has_element?(workspace, ~s(a[href="/cases/#{case_id}/reports"]), "Reports")

      {:ok, lv, _html} = live(conn, ~p"/cases/#{case_id}/reports")

      assert has_element?(lv, "#case-report-#{report.id}", "acme_lib leaks secrets")
      assert has_element?(lv, "#case-report-#{report.id}", "case_report_reporter")
    end

    test "an assigned supporter sees the report through the case, but not directly", %{
      conn: conn,
      poc: poc,
      supporter: supporter,
      report: report,
      case_id: case_id
    } do
      Cases.assign_case_user!(%{case_id: case_id, user_id: supporter.id}, actor: poc)

      conn = log_in(conn, supporter)
      {:ok, workspace, _html} = live(conn, ~p"/cases/#{case_id}")
      assert has_element?(workspace, ~s(a[href="/cases/#{case_id}/reports"]), "Reports")

      {:ok, lv, html} = live(conn, ~p"/cases/#{case_id}/reports")

      # Visible through the case relationship (accessing_from) …
      assert has_element?(lv, "#case-report-#{report.id}", "acme_lib leaks secrets")
      # … including the reporter's name, while field policies hide the rest.
      assert has_element?(lv, "#case-report-#{report.id}", "case_report_reporter name")
      refute html =~ "case_report_reporter@example.com"

      # … and direct report reads/lists stay POC-only.
      assert Cases.list_vulnerability_reports!(actor: supporter) == []

      assert {:error, %Ash.Error.Invalid{}} =
               Ash.get(Varsel.Cases.VulnerabilityReport, report.id, actor: supporter)

      # The same field scoping holds for a direct authorized load through the case.
      loaded_case =
        Cases.get_case!(case_id, actor: supporter, load: [vulnerability_reports: [:reporter]])

      [loaded_report] = loaded_case.vulnerability_reports
      assert loaded_report.reporter.name == "case_report_reporter name"
      assert %Ash.ForbiddenField{} = loaded_report.reporter.notification_email
    end

    test "a case without reports has no Reports tab", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "No reports"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      refute has_element?(lv, ~s(a[href="/cases/#{case_record.id}/reports"]))
    end
  end

  describe "notification auto-read" do
    test "visiting a case marks the actor's unread notifications for it as read", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Auto-read on visit"})

      Notifications.record_notification!(
        %{kind: :proposal_opened, user_id: poc.id, case_id: case_record.id},
        authorize?: false
      )

      assert [_unread] = Notifications.list_unread_notifications!(actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert render(lv) =~ case_record.title
      assert Notifications.list_unread_notifications!(actor: poc) == []
    end

    # The workspace shows the newest comments in its rail but is not where
    # they are read, so it leaves them for the Comments tab.
    test "visiting the workspace leaves a comment notification unread", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Comment stays unread"})

      Notifications.record_notification!(
        %{kind: :comment_posted, user_id: poc.id, case_id: case_record.id},
        authorize?: false
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert render(lv) =~ case_record.title

      assert [%{kind: :comment_posted}] = Notifications.list_unread_notifications!(actor: poc)
    end

    test "visiting leaves another user's unread notifications for the same case untouched", %{
      conn: conn,
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc, %{title: "Not my notification"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      Notifications.record_notification!(
        %{kind: :comment_posted, user_id: supporter.id, case_id: case_record.id},
        authorize?: false
      )

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      assert render(lv) =~ case_record.title
      assert [_still_unread] = Notifications.list_unread_notifications!(actor: supporter)
    end
  end

  describe "the out-of-date archive scope" do
    defp drifted_case(title, drift) do
      Fixtures.archived_case(:published, title, DateTime.utc_now(), %{
        record_drift: drift,
        drift_checked_at: DateTime.utc_now()
      })
    end

    test "lists the drifted, blocked and failed published cases", %{conn: conn, poc: poc} do
      drifted = drifted_case("Drifted record", :drifted)
      drifted_case("Blocked record", :blocked)
      drifted_case("Failed record", :failed)
      drifted_case("Synced record", :in_sync)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive&scope=drifted")
      html = render(lv)

      assert html =~ "Drifted record"
      assert html =~ "Blocked record"
      assert html =~ "Failed record"
      refute html =~ "Synced record"
      assert html =~ "Check failed"

      assert lv
             |> element(~s{a[href*="scope=drifted"] .tabular-nums})
             |> render()
             |> LazyHTML.from_fragment()
             |> LazyHTML.text()
             |> String.trim() == "3"

      assert has_element?(lv, ~s{a[href="/cases/#{drifted.id}/cve/diff"]})
    end

    test "is not offered below POC", %{conn: conn, supporter: supporter} do
      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases?face=archive")

      refute has_element?(lv, ~s{a[href*="scope=drifted"]})
    end

    test "rechecks every published case", %{conn: conn, poc: poc} do
      drifted = drifted_case("Drifted record", :drifted)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive&scope=drifted")
      lv |> element("#recheck-drift") |> render_click()

      assert render(lv) =~ "Rechecking every published case."
      assert Ash.get!(Case, drifted.id, authorize?: false).drift_checked_at == nil
    end

    test "rechecks one published case from its row", %{conn: conn, poc: poc} do
      blocked = drifted_case("Blocked record", :blocked)
      other = drifted_case("Other record", :drifted)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases?face=archive&scope=drifted")
      lv |> element("#recheck-drift-#{blocked.id}") |> render_click()

      assert render(lv) =~ "Rechecking Blocked record."
      assert Ash.get!(Case, blocked.id, authorize?: false).drift_checked_at == nil
      assert Ash.get!(Case, other.id, authorize?: false).drift_checked_at
    end

    test "rechecks a published case from its actions menu", %{conn: conn, poc: poc} do
      blocked = drifted_case("Blocked record", :blocked)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{blocked.id}")
      lv |> element("#recheck-case-drift") |> render_click()

      assert render(lv) =~ "Drift recheck queued."
      assert Ash.get!(Case, blocked.id, authorize?: false).drift_checked_at == nil
    end

    test "offers no recheck in the actions menu of an unpublished case", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Still a draft"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute has_element?(lv, "#recheck-case-drift")
    end

    test "offers no recheck in the actions menu below POC", %{conn: conn, supporter: supporter} do
      blocked = drifted_case("Blocked record", :blocked)
      Cases.assign_case_user!(%{case_id: blocked.id, user_id: supporter.id}, authorize?: false)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{blocked.id}")

      refute has_element?(lv, "#recheck-case-drift")
    end
  end
end
