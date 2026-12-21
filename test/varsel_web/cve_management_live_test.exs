# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.VarselLiveTest do
  use VarselWeb.ConnCase, async: true

  import ExUnit.CaptureLog
  import Phoenix.LiveViewTest

  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Accounts.User
  alias Varsel.CVE.CveRecord
  alias Varsel.CVE.MitreCveApi

  @year Date.utc_today().year

  defp register(handle, role) do
    sub = System.unique_integer([:positive])

    user =
      Ash.create!(
        User,
        %{
          user_info: %{
            "sub" => sub,
            "preferred_username" => handle,
            "name" => "#{handle} name",
            "email" => Varsel.Fixtures.email(handle, sub)
          },
          oauth_tokens: %{"access_token" => "gho_token"}
        },
        action: :register_with_github,
        authorize?: false
      )

    if role && role != user.role do
      Ash.update!(user, %{role: role}, action: :set_role, authorize?: false)
    else
      user
    end
  end

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  defp open_drafts(lv), do: lv |> element(~s{#draft-panel button}, "Show IDs ▾") |> render_click()

  defp reserved_record(cve_id) do
    reservation_json = %{
      "cve_id" => cve_id,
      "cve_year" => to_string(@year),
      "owning_cna" => "EEF",
      "reserved" => "#{@year}-01-01T00:00:00.000Z",
      "state" => "RESERVED"
    }

    Ash.create!(CveRecord, %{reservation_json: reservation_json},
      action: :reserve,
      authorize?: false
    )
  end

  defp published_record(cve_id, title) do
    cve_json = %{
      "dataType" => "CVE_RECORD",
      "dataVersion" => "5.1",
      "cveMetadata" => %{"cveId" => cve_id, "state" => "PUBLISHED"},
      "containers" => %{"cna" => %{"title" => title}}
    }

    Ash.create!(CveRecord, %{cve_json: cve_json}, action: :import, authorize?: false)
  end

  test "a POC sees the reserved pool summary and every non-reserved record", %{conn: conn} do
    poc = register("poc", :poc)
    reserved_record("CVE-#{@year}-1001")
    published_record("CVE-#{@year}-1002", "Published thing")

    {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cves")

    assert html =~ "CVE records"
    assert html =~ "Reserved pool"
    assert html =~ "CVE-#{@year}-1001"
    assert html =~ "CVE-#{@year}-1002"
    assert html =~ "Published thing"

    # The panel's facts are labeled pairs: the oldest reservation renders
    # date + age in days (stale-amber past 30 days).
    assert html =~ "oldest"
    assert html =~ ~r/#{@year}-01-01 · \d+ d/

    # The console keeps its feeds paragraph and read-only rows: click-through
    # is the public variant's grammar.
    assert html =~ "CVE index (JSON)"
    refute has_element?(lv, "tbody tr[phx-click]")
  end

  test "the reserved pool stays collapsed and action-free until expanded", %{conn: conn} do
    poc = register("poc", :poc)
    reserved_record("CVE-#{@year}-1001")

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    refute has_element?(lv, "button", "Reject")
    refute has_element?(lv, "#pool-ids")

    html = lv |> element("button", "Show IDs ▾") |> render_click()
    assert html =~ "reserved #{@year}-01-01"
    assert has_element?(lv, ~s{#pool-ids button[phx-value-id]}, "Reject")

    lv |> element("button", "Hide IDs ▴") |> render_click()
    refute has_element?(lv, "#pool-ids")
  end

  test "drafts sit in their own collapsed panel below the published table", %{conn: conn} do
    poc = register("poc", :poc)
    published_record("CVE-#{@year}-1002", "Published thing")

    draft =
      "CVE-#{@year}-1003"
      |> reserved_record()
      |> Ash.update!(%{}, action: :assign, authorize?: false)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    assert has_element?(lv, "tbody td", "Published thing")
    refute has_element?(lv, "tbody td", "CVE-#{@year}-1003")
    refute has_element?(lv, "#draft-ids")
    assert has_element?(lv, "#draft-panel", "CVE-#{@year}-1003")
    assert has_element?(lv, "#draft-panel", "oldest")

    open_drafts(lv)
    assert has_element?(lv, "#draft-#{draft.id}", "CVE-#{@year}-1003")
  end

  test "searches records by CVE ID or title", %{conn: conn} do
    poc = register("poc", :poc)
    published_record("CVE-#{@year}-1002", "Published thing")
    published_record("CVE-#{@year}-1003", "Another record")

    {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cves")

    # At rest the toolbar's right side carries a faint total.
    assert html =~ "2 records"

    html =
      lv
      |> form("#cve-record-search", %{"query" => "published TH"})
      |> render_change()

    assert html =~ "Published thing"
    refute html =~ "Another record"
    # While a query is live it becomes the info-toned match count.
    assert html =~ "1 matches “published TH”"
  end

  test "paginates past 25 non-reserved records", %{conn: conn} do
    poc = register("poc", :poc)
    for n <- 1001..1030, do: published_record("CVE-#{@year}-#{n}", "Bulk #{n}")

    {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cves")

    assert html =~ "30 records"
    assert has_element?(lv, ~s{input[name="page"][value="1"]})
    assert html =~ "of 2"

    lv |> element(~s{form[phx-submit=jump_page] a}, "»") |> render_click()
    assert_patch(lv, "/cves?offset=25")
    assert has_element?(lv, ~s{input[name="page"][value="2"]})

    lv |> form("form[phx-submit=jump_page]", %{"page" => "1"}) |> render_submit()
    assert has_element?(lv, ~s{input[name="page"][value="1"]})
  end

  test "reserved records never appear in the paginated records table", %{conn: conn} do
    poc = register("poc", :poc)
    reserved_record("CVE-#{@year}-1001")
    published_record("CVE-#{@year}-1002", "Published thing")

    {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cves")

    assert html =~ "1 record"
  end

  test "'Reserve a new one' drafts the oldest pool ID", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1003")

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Reserve a new one") |> render_click()

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
    open_drafts(lv)
    assert has_element?(lv, "#draft-#{record.id}", "Draft")
  end

  test "'Reserve a new one' with an empty pool flashes an error", %{conn: conn} do
    poc = register("poc", :poc)
    published_record("CVE-#{@year}-1004", "Only published")

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    html = lv |> element("button", "Reserve a new one") |> render_click()

    assert html =~ "No reserved IDs in the pool."
  end

  test "rejecting a pool ID swaps the row to an inline confirm, no modal", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1005")

    Req.Test.stub(MitreCveApi, fn conn ->
      if conn.method == "PUT" do
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      else
        Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Show IDs ▾") |> render_click()

    refute has_element?(lv, "#reject-modal")

    lv |> element(~s{button[phx-value-id="#{record.id}"]}, "Reject") |> render_click()
    assert render(lv) =~ "reject at MITRE? can&#39;t be reused"
    refute has_element?(lv, "#reject-modal")
    # The pool confirm stays two-button fixed-copy — no reason input.
    refute has_element?(lv, ~s{#pool-ids input[name="reason"]})

    lv
    |> element(~s{button[phx-click="reject"][phx-value-id="#{record.id}"]})
    |> render_click()

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :rejected

    html = render(lv)
    refute html =~ "reject at MITRE?"
    # The ID leaves the pool and reappears in the rejected summary panel.
    assert html =~ ~s(id="rejected-panel")
    assert html =~ "CVE-#{@year}-1005"
  end

  test "withholding a pool ID takes it out of the pool into its own panel", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1010")

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Show IDs ▾") |> render_click()

    lv
    |> element(~s{button[phx-click="withhold_prompt"][phx-value-id="#{record.id}"]})
    |> render_click()

    # The reason starts empty — a prefilled one gets accepted unedited, which
    # is exactly the hold nobody can account for later.
    html = render(lv)
    assert html =~ "held for what?"
    assert html =~ ~s(name="reason" value="")

    # Submitting it blank is refused rather than written as a nil reason.
    html =
      lv
      |> form(~s{#pool-ids form[phx-submit="withhold"]}, %{reason: "  "})
      |> render_submit()

    assert html =~ "Could not withhold"
    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved

    lv
    |> form(~s{#pool-ids form[phx-submit="withhold"]}, %{reason: "Held by the old system"})
    |> render_submit()

    withheld = Ash.get!(CveRecord, record.id, authorize?: false)
    assert withheld.state == :withheld
    assert withheld.withhold_reason == "Held by the old system"

    # It leaves the reserved pool and surfaces in the withheld panel, which
    # carries the reason once expanded.
    assert render(lv) =~ ~s(id="withheld-panel")

    html = lv |> element(~s{#withheld-panel button}, "Show IDs ▾") |> render_click()
    assert html =~ "CVE-#{@year}-1010"
    assert html =~ "Held by the old system"
  end

  test "a withheld ID is not handed out by 'Reserve a new one'", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1011")

    Ash.update!(record, %{withhold_reason: "Held by the old system"},
      action: :withhold,
      authorize?: false
    )

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    html = lv |> element("button", "Reserve a new one") |> render_click()

    assert html =~ "No reserved IDs in the pool."
    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :withheld
  end

  test "a withheld ID can be released back into a draft", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1013")

    Ash.update!(record, %{withhold_reason: "Held by the old system"},
      action: :withhold,
      authorize?: false
    )

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element(~s{#withheld-panel button}, "Show IDs ▾") |> render_click()

    lv
    |> element(~s{#withheld-ids button[phx-click="release"][phx-value-id="#{record.id}"]})
    |> render_click()

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft

    html = render(lv)
    assert html =~ "Released CVE-#{@year}-1013"
    # It joins the drafts rather than the reserved pool.
    refute html =~ ~s(id="withheld-panel")
    open_drafts(lv)
    assert has_element?(lv, "#draft-#{record.id}", "Draft")
  end

  test "a withheld ID can be discarded from its panel", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1012")

    Ash.update!(record, %{withhold_reason: "Held by the old system"},
      action: :withhold,
      authorize?: false
    )

    Req.Test.stub(MitreCveApi, fn conn ->
      if conn.method == "PUT" do
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      else
        Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element(~s{#withheld-panel button}, "Show IDs ▾") |> render_click()

    lv
    |> element(~s{#withheld-ids button[phx-click="reject_prompt"][phx-value-id="#{record.id}"]})
    |> render_click()

    lv
    |> element(~s{#withheld-ids button[phx-click="reject"][phx-value-id="#{record.id}"]})
    |> render_click()

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :rejected

    html = render(lv)
    assert html =~ ~s(id="rejected-panel")
    refute html =~ ~s(id="withheld-panel")
  end

  test "a draft row with no open case can return to the pool", %{conn: conn} do
    poc = register("poc", :poc)

    record =
      "CVE-#{@year}-1015"
      |> reserved_record()
      |> Ash.update!(%{}, action: :assign, authorize?: false)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")
    open_drafts(lv)

    lv
    |> element(
      ~s{button[phx-click="return_to_pool"][phx-value-id="#{record.id}"][title="Return to pool"]},
      "Release"
    )
    |> render_click()

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved

    html = render(lv)
    assert html =~ "Returned CVE-#{@year}-1015 to the pool."
    refute has_element?(lv, ~s{button[phx-click="return_to_pool"]})
  end

  test "a draft row held by a case cannot return to the pool", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1016")
    case_record = Varsel.Cases.open_case!(%{title: "Holds the ID"}, actor: poc)
    Varsel.Cases.assign_case_cve_id!(case_record, %{cve_record_id: record.id}, actor: poc)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    open_drafts(lv)
    assert has_element?(lv, "#draft-#{record.id}", "Draft")
    refute has_element?(lv, ~s{button[phx-click="return_to_pool"]})
  end

  test "a draft row is rejectable inline from the draft panel", %{conn: conn} do
    poc = register("poc", :poc)

    record =
      "CVE-#{@year}-1007"
      |> reserved_record()
      |> Ash.update!(%{}, action: :assign, authorize?: false)

    Req.Test.stub(MitreCveApi, fn conn ->
      if conn.method == "PUT" do
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      else
        Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")
    open_drafts(lv)

    lv
    |> element(~s{button[phx-click="reject_prompt"][phx-value-id="#{record.id}"]})
    |> render_click()

    assert render(lv) =~ "reject at MITRE? can&#39;t be reused"
    # The reason input arrives prefilled with the fixed copy it replaces.
    assert has_element?(lv, ~s{input[name="reason"][value="Rejected before publication"]})

    lv
    |> form(~s{form[phx-submit="reject"]})
    |> render_submit()

    rejected = Ash.get!(CveRecord, record.id, authorize?: false)
    assert rejected.state == :rejected
    assert rejected.rejection_reason == "Rejected before publication"
    assert has_element?(lv, "#rejected-panel")
  end

  test "a draft-row reject records the edited reason", %{conn: conn} do
    poc = register("poc", :poc)

    record =
      "CVE-#{@year}-1008"
      |> reserved_record()
      |> Ash.update!(%{}, action: :assign, authorize?: false)

    Req.Test.stub(MitreCveApi, fn conn ->
      if conn.method == "PUT" do
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      else
        Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")
    open_drafts(lv)

    lv
    |> element(~s{button[phx-click="reject_prompt"][phx-value-id="#{record.id}"]})
    |> render_click()

    lv
    |> form(~s{form[phx-submit="reject"]}, %{"reason" => "Duplicate of CVE-#{@year}-1002"})
    |> render_submit()

    rejected = Ash.get!(CveRecord, record.id, authorize?: false)
    assert rejected.state == :rejected
    assert rejected.rejection_reason == "Duplicate of CVE-#{@year}-1002"
    assert has_element?(lv, "#rejected-panel")
  end

  test "cancelling a pool reject restores the plain row", %{conn: conn} do
    poc = register("poc", :poc)
    record = reserved_record("CVE-#{@year}-1006")

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Show IDs ▾") |> render_click()
    lv |> element(~s{button[phx-value-id="#{record.id}"]}, "Reject") |> render_click()
    assert render(lv) =~ "reject at MITRE?"

    html = lv |> element("button", "Cancel") |> render_click()

    refute html =~ "reject at MITRE?"
    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved
  end

  test "'Sync pool' imports, syncs published records, and syncs the pool", %{conn: conn} do
    poc = register("poc", :poc)
    cve_id = "CVE-#{@year}-1010"
    reserved_cve_id = "CVE-#{@year}-1011"

    cve_json = %{
      "dataType" => "CVE_RECORD",
      "dataVersion" => "5.1",
      "cveMetadata" => %{
        "cveId" => cve_id,
        "state" => "PUBLISHED",
        "dateUpdated" => "#{@year}-01-02T00:00:00.000Z"
      },
      "containers" => %{"cna" => %{"title" => "Imported thing"}}
    }

    reservation_json = %{
      "cve_id" => reserved_cve_id,
      "cve_year" => to_string(@year),
      "owning_cna" => "EEF",
      "reserved" => "#{@year}-01-01T00:00:00.000Z",
      "state" => "RESERVED"
    }

    Req.Test.stub(MitreCveApi, fn conn ->
      conn = Plug.Conn.fetch_query_params(conn)

      cond do
        conn.method == "GET" && String.ends_with?(conn.request_path, "/cve-id") ->
          entries =
            case {conn.query_params["state"], conn.query_params["page"]} do
              {"PUBLISHED", "1"} -> [%{"cve_id" => cve_id}]
              {"RESERVED", "1"} -> [reservation_json]
              _other -> []
            end

          Req.Test.json(conn, %{"cve_ids" => entries})

        conn.method == "GET" ->
          Req.Test.json(conn, cve_json)

        true ->
          Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Sync pool") |> render_click()
    render_async(lv, 5000)

    # The button reports the finished sync where the action was taken.
    assert render(lv) =~ "Synced"

    by_id =
      CveRecord
      |> Ash.read!(authorize?: false, load: [:cve_id])
      |> Map.new(&{&1.cve_id, &1})

    assert by_id[cve_id].state == :published
    # last_synced_at is only written by :sync_from_mitre, proving the sync ran
    # after the import brought the record in.
    assert %DateTime{} = by_id[cve_id].last_synced_at

    assert by_id[reserved_cve_id].state == :reserved
  end

  test "a 'Sync pool' that MITRE refuses says which step failed", %{conn: conn} do
    poc = register("poc", :poc)

    Req.Test.stub(MitreCveApi, fn conn ->
      conn |> Plug.Conn.put_status(500) |> Req.Test.json(%{"message" => "MITRE is down"})
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    lv |> element("button", "Sync pool") |> render_click()
    render_async(lv, 5000)

    assert has_element?(lv, "#flash-error", "MITRE sync failed while importing published records")
    refute has_element?(lv, "#flash-error", "Unexpected error")
    assert has_element?(lv, "button", "Sync pool")
  end

  test "a 'Sync pool' that crashes shows one fixed line", %{conn: conn} do
    poc = register("poc", :poc)

    Req.Test.stub(MitreCveApi, fn _conn -> raise "the MITRE stub crashed" end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    capture_log(fn ->
      lv |> element("button", "Sync pool") |> render_click()
      render_async(lv, 5000)
    end)

    assert has_element?(
             lv,
             "#flash-error",
             "Unexpected error. The details are in the server log."
           )

    refute has_element?(lv, "#flash-error", "the MITRE stub crashed")
    assert has_element?(lv, "button", "Sync pool")
  end

  test "the list updates live when a record changes out-of-band", %{conn: conn} do
    poc = register("poc", :poc)
    record = published_record("CVE-#{@year}-1005", "Live thing")

    Req.Test.stub(MitreCveApi, fn conn ->
      if conn.method == "PUT" do
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      else
        Plug.Conn.send_resp(conn, 405, "Method Not Allowed")
      end
    end)

    {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

    refute has_element?(lv, "#rejected-panel")

    Ash.update!(record, %{rejection_reason: "out of band"}, action: :reject, authorize?: false)

    # The record leaves the table and its ID lands in the rejected panel.
    html = render(lv)
    refute html =~ "Live thing"
    assert html =~ ~s(id="rejected-panel")
  end

  describe "manage as case" do
    test "a record with no case offers the action, and taking it lands on the case", %{conn: conn} do
      poc = register("poc", :poc)
      record = published_record("CVE-#{@year}-1006", "Legacy thing")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

      assert has_element?(lv, ~s{button[phx-value-id="#{record.id}"]}, "manage as case")

      {:error, {:live_redirect, %{to: to}}} =
        lv |> element(~s{button[phx-value-id="#{record.id}"]}, "manage as case") |> render_click()

      case_record =
        Ash.load!(Ash.reload!(record, authorize?: false), [:case], authorize?: false).case

      assert to == "/cases/#{case_record.id}"
      assert case_record.state == :draft
      assert case_record.title == "Legacy thing"
    end

    test "the action is gone once the record has a case", %{conn: conn} do
      poc = register("poc", :poc)
      record = published_record("CVE-#{@year}-1007", "Already managed")

      Varsel.Cases.adopt_cve_record!(%{cve_record_id: record.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves")

      refute has_element?(lv, ~s{button[phx-value-id="#{record.id}"]}, "manage as case")
      # The row points at the case it now has instead.
      assert has_element?(lv, ~s{a[href^="/cases/"]}, "case")
    end

    test "a supporter is never offered the action", %{conn: conn} do
      register("first", :poc)
      supporter = register("supporter", :supporter)
      published_record("CVE-#{@year}-1009", "Not yours")

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cves")

      refute has_element?(lv, "button", "manage as case")
    end
  end

  test "a non-POC sees only published records and no management controls", %{conn: conn} do
    register("first", :poc)
    supporter = register("supporter", :supporter)
    reserved_record("CVE-#{@year}-1001")
    published_record("CVE-#{@year}-1002", "Published thing")

    {:ok, _lv, html} = conn |> log_in(supporter) |> live(~p"/cves")

    assert html =~ "Issued CVEs"
    assert html =~ "Published thing"
    refute html =~ "CVE-#{@year}-1001"
    refute html =~ "Reserved pool"
    refute html =~ "Sync pool"
    refute html =~ "Reserve a new one"
  end

  test "an anonymous visitor sees the public list", %{conn: conn} do
    reserved_record("CVE-#{@year}-1001")
    published_record("CVE-#{@year}-1002", "Published thing")

    {:ok, _lv, html} = live(conn, ~p"/cves")

    assert html =~ "Issued CVEs"
    assert html =~ "Published thing"
    refute html =~ "CVE-#{@year}-1001"
  end

  describe "edit page" do
    test "renders the record's cve_json as pretty JSON", %{conn: conn} do
      poc = register("poc", :poc)
      record = published_record("CVE-#{@year}-2001", "Editable")

      {:ok, _lv, html} = conn |> log_in(poc) |> live(~p"/cves/manage/#{record.id}")

      assert html =~ "Edit CVE-#{@year}-2001"
      assert html =~ "CVE_RECORD"
      assert html =~ "Editable"
    end

    test "invalid JSON shows an error and keeps the edited text", %{conn: conn} do
      poc = register("poc", :poc)
      record = published_record("CVE-#{@year}-2002", "Editable")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cves/manage/#{record.id}")

      html =
        lv
        |> form("form", %{"cve_json" => "{not valid json"})
        |> render_submit()

      assert html =~ "Invalid JSON."
      assert html =~ "{not valid json"
    end
  end
end
