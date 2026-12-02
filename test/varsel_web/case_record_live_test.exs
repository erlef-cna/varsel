# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CaseRecordLiveTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest

  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Cases
  alias Varsel.Fixtures

  # Rendering a case loads the markdown and subprocess NIFs and the JSON schema
  # validators, which costs ~40 ms once per VM. Under the parallel suite that
  # lands outside the 100 ms `render_async/1` default.
  @render_timeout 1000

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  # Links the case to a record that MITRE already holds, so the case is an
  # amendment in progress.
  defp link_published_record(case_record, cve_record) do
    Varsel.Repo.query!(
      "UPDATE cases SET cve_record_id = $1 WHERE id = $2",
      [Ecto.UUID.dump!(cve_record.id), Ecto.UUID.dump!(case_record.id)]
    )
  end

  setup %{conn: conn} do
    poc = Fixtures.register_user("case_record_poc", :poc)
    %{conn: conn, poc: poc}
  end

  describe "tabs" do
    test "every tab links to the others and marks its own", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Tabbed case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      for {path, label} <- [
            {"github", "GitHub"},
            {"cve", "CVE"},
            {"osv", "OSV"},
            {"advisory", "Advisory"},
            {"publication", "Publication"}
          ] do
        assert has_element?(lv, ~s(a[href="/cases/#{case_record.id}/#{path}"]), label)
      end

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")

      assert has_element?(lv, ~s(a[href="/cases/#{case_record.id}"]), "Workspace")

      assert lv |> element(~s(a[href="/cases/#{case_record.id}/cve"] span)) |> render() =~
               "font-bold"
    end

    test "a case the actor cannot read renders the not-found page", %{conn: conn} do
      poc = Fixtures.register_user("case_record_other_poc", :poc)
      case_record = Fixtures.open_case(poc)
      stranger = Fixtures.register_user("case_record_stranger", :supporter)
      conn = log_in(conn, stranger)

      assert_error_sent(404, fn -> get(conn, ~p"/cases/#{case_record.id}/cve") end)
    end

    test "lifecycle actions work from a record tab", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/osv")

      lv |> element("button", "Request review") |> render_click()
      assert Ash.get!(Cases.Case, case_record.id, authorize?: false).state == :review

      assert render(lv) =~ "Approve"
    end

    test "publish lives on the Publication tab only", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Gated case", description_md: "desc"})
      case_record = Cases.request_case_review!(case_record, actor: poc)
      Cases.approve_case!(case_record, actor: poc)

      {:ok, lv, html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      refute html =~ ~s(phx-value-action="publish")
      refute render_async(lv, @render_timeout) =~ ~s(phx-value-action="publish")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")
      refute render_async(lv, @render_timeout) =~ ~s(phx-value-action="publish")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/publication")
      html = render_async(lv, @render_timeout)

      assert html =~ ~s(phx-value-action="publish")
      assert html =~ "opacity-45"
      assert html =~ "blocking publish"
    end

    test "an approved case links to the Publication tab", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Approved case", description_md: "desc"})
      case_record = Cases.request_case_review!(case_record, actor: poc)
      Cases.approve_case!(case_record, actor: poc)

      publication = ~s{a[href="/cases/#{case_record.id}/publication"]}

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")
      assert has_element?(lv, publication, "Publish")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")
      render_async(lv, @render_timeout)
      assert has_element?(lv, publication, "Publish")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/publication")
      render_async(lv, @render_timeout)
      refute has_element?(lv, publication, "Publish")
    end

    test "a draft case offers no publish link", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Draft case"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      refute has_element?(lv, ~s{a[href="/cases/#{case_record.id}/publication"]}, "Publish")
    end
  end

  describe "Publication tab" do
    test "validation renders per-check rows with blocker deep links, not an alert box", %{
      conn: conn,
      poc: poc
    } do
      case_record = Fixtures.open_case(poc, %{title: "Preview case", description_md: "desc"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/publication")
      html = render_async(lv, @render_timeout)

      # Findings are ✗ rows, not an alert/callout box.
      refute html =~ "alert-warning"
      assert html =~ "✗"

      # EEF policy findings get per-section deep links into the workspace.
      assert html =~ "CVSS v4 vector for the GENERAL scenario is missing"
      assert has_element?(lv, ~s(a[href="/cases/#{case_record.id}#severity"]), "Go to severity")

      # Known validator findings link to the section that fixes them: the
      # missing-references cvelint error deep-links to the references section.
      assert has_element?(
               lv,
               ~s(a[href="/cases/#{case_record.id}#references"]),
               "Go to references"
             )

      # Validation runs against a placeholder CVE ID (no assignment needed), so
      # the per-check rows render.
      assert html =~ "cvelint"
      assert html =~ "CVE record schema"
      assert html =~ "Hex packages exist"
    end

    test "re-render renders the record again", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Stale case", description_md: "desc"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/publication")
      render_async(lv, @render_timeout)

      Cases.edit_case!(case_record, %{title: "Fresh case"}, actor: poc)

      lv |> element("button", "Re-render") |> render_click()
      html = render_async(lv, @render_timeout)

      assert html =~ "Fresh case"
    end
  end

  describe "a case that stops being readable while the page is open" do
    # The row is deleted in the database, so no notification reloads the page
    # before the next render asks for the case.
    defp lose_access(case_record, user) do
      Varsel.Repo.query!(
        "DELETE FROM case_assignments WHERE case_id = $1 AND user_id = $2",
        [Ecto.UUID.dump!(case_record.id), Ecto.UUID.dump!(user.id)]
      )
    end

    test "a re-render says why it failed", %{conn: conn, poc: poc} do
      reader = Fixtures.register_user("case_record_lost_render")
      case_record = Fixtures.open_case(poc, %{title: "Lost case", description_md: "desc"})
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: reader.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(reader) |> live(~p"/cases/#{case_record.id}/cve")
      render_async(lv, @render_timeout)

      lose_access(case_record, reader)
      lv |> element("button", "Re-render") |> render_click()
      render_async(lv, @render_timeout)

      assert has_element?(lv, "#flash-error", "Rendering failed:")
      refute has_element?(lv, "#flash-error", "Unexpected error")
    end

    test "a diff says why it failed", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      reader = Fixtures.register_user("case_record_lost_diff")
      cve_record = Fixtures.published_cve_record("CVE-#{year}-55561", "Old title")
      case_record = Fixtures.open_case(poc, %{title: "New title"})
      link_published_record(case_record, cve_record)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: reader.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(reader) |> live(~p"/cases/#{case_record.id}/cve")
      render_async(lv, @render_timeout)

      lose_access(case_record, reader)
      lv |> element("a", "Diff to published") |> render_click()
      render_async(lv, @render_timeout)

      assert has_element?(lv, "#flash-error", "Diff failed:")
      refute has_element?(lv, "#flash-error", "Unexpected error")
    end
  end

  describe "CVE tab" do
    test "shows the open, syntax-tinted CNA container", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "JSON case", description_md: "desc"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")
      html = render_async(lv, @render_timeout)

      # The JSON is open (no <details>), Lumis-highlighted: keys are
      # .l-property tokens, string values .l-string.
      refute html =~ "CNA container JSON"
      assert html =~ ~s(<span class="l-property">&quot;descriptions&quot;</span>)
      assert html =~ ~s(<span class="l-string">)
    end

    test "amendments offer a diff against the published container", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      cve_record = Fixtures.published_cve_record("CVE-#{year}-55555", "Old title")
      case_record = Fixtures.open_case(poc, %{title: "New title"})
      link_published_record(case_record, cve_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")
      assert render_async(lv, @render_timeout) =~ "Diff to published"

      lv |> element("a", "Diff to published") |> render_click()
      assert_patch(lv, ~p"/cases/#{case_record.id}/cve/diff")
      html = render_async(lv, @render_timeout)

      # The published title leaves, the case title arrives, tinted by the
      # Lumis diff grammar's minus/plus tokens.
      assert html =~ "Old title"
      assert html =~ "New title"
      assert html =~ ~s(<span class="l-diff-minus">)
      assert html =~ ~s(<span class="l-diff-plus">)

      lv |> element("a", "Record") |> render_click()
      assert_patch(lv, ~p"/cases/#{case_record.id}/cve")
      refute render(lv) =~ ~s(<span class="l-diff-minus">)
    end

    test "the diff route opens the diff at once and survives a re-render", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      cve_record = Fixtures.published_cve_record("CVE-#{year}-55557", "Old title")
      case_record = Fixtures.open_case(poc, %{title: "New title"})
      link_published_record(case_record, cve_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve/diff")
      assert render_async(lv, @render_timeout) =~ ~s(<span class="l-diff-minus">)

      lv |> element("button", "Re-render") |> render_click()
      assert render_async(lv, @render_timeout) =~ ~s(<span class="l-diff-minus">)
    end

    test "a POC republishes a published case from its diff", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      cve_record = Fixtures.published_cve_record("CVE-#{year}-55558", "Old title")
      case_record = Fixtures.open_case(poc, %{title: "New title"})
      link_published_record(case_record, cve_record)
      Ash.Seed.update!(case_record, %{state: :published})

      supporter = Fixtures.register_user("republish_viewer", :supporter)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(supporter) |> live(~p"/cases/#{case_record.id}/cve/diff")
      render_async(lv, @render_timeout)
      refute has_element?(lv, "#republish")

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve/diff")
      render_async(lv, @render_timeout)
      lv |> element("#republish") |> render_click()

      # The bare case cannot pass validation, so the refusal comes back as a flash.
      assert render_async(lv, @render_timeout) =~
               "CVSS v4 vector for the GENERAL scenario is missing"
    end

    test "never-published cases show no diff button", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/cve")

      refute render_async(lv, @render_timeout) =~ "Diff to published"
    end
  end

  describe "Advisory tab" do
    test "renders the included sections as one markdown document", %{conn: conn, poc: poc} do
      Fixtures.seed_attack_pattern(593, "Session Hijacking")

      case_record =
        Fixtures.open_case(poc, %{
          title: "Advisory case",
          description_md: "Sessions **outlive** logout.",
          technical_analysis_md: "The token is never revoked.",
          workarounds_md: "Rotate the signing secret."
        })

      impact = Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 593}, actor: poc)

      Cases.edit_case_impact!(impact, %{description_md: "Any logged-out session replays."}, actor: poc)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/advisory")
      markdown = lv |> render_async(@render_timeout) |> advisory_markdown()

      assert markdown =~ "## Summary"
      assert markdown =~ "Sessions **outlive** logout."
      assert markdown =~ "## Details"
      assert markdown =~ "The token is never revoked."
      assert markdown =~ "## Impact"
      assert markdown =~ "Any logged-out session replays."
      assert markdown =~ "## Workarounds"
      refute markdown =~ "## Proof of concept"

      # Unticking a section drops it from the document.
      markdown =
        lv
        |> form("#advisory-sections", %{"workarounds" => "false", "details" => "false"})
        |> render_change()
        |> advisory_markdown()

      assert markdown =~ "## Summary"
      refute markdown =~ "## Details"
      refute markdown =~ "## Workarounds"
      assert markdown =~ "## Impact"
    end

    # The highlighted code block's text, one line per rendered line.
    defp advisory_markdown(html) do
      html |> LazyHTML.from_document() |> LazyHTML.query("pre.lumis") |> LazyHTML.text()
    end
  end

  describe "OSV tab" do
    test "says why a record without packages has no OSV document", %{conn: conn, poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "OSV case", description_md: "desc"})

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/osv")

      assert render_async(lv, @render_timeout) =~
               "No OSV record: No hex, npm, or git repositories"
    end

    test "diffs against the published OSV record", %{conn: conn, poc: poc} do
      year = Date.utc_today().year
      cve_record = Fixtures.published_cve_record("CVE-#{year}-55556", "Old title")

      now = DateTime.utc_now()

      Ash.create!(
        Varsel.CVE.OsvRecord,
        %{
          osv_id: "EEF-CVE-#{year}-55556",
          cve_record_id: cve_record.id,
          osv_json: %{"id" => "EEF-CVE-#{year}-55556", "summary" => "Old summary"},
          content_hash: "old",
          modified_at: now,
          synced_at: now
        },
        action: :create,
        authorize?: false
      )

      case_record = Fixtures.open_case(poc, %{title: "New title"})
      link_published_record(case_record, cve_record)

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/osv")
      render_async(lv, @render_timeout)

      lv |> element("a", "Diff to published") |> render_click()
      assert_patch(lv, ~p"/cases/#{case_record.id}/osv/diff")
      html = render_async(lv, @render_timeout)

      # The case has no packages, so the preview derives no OSV document: the
      # published one leaves in full.
      assert html =~ "Old summary"
      assert html =~ ~s(<span class="l-diff-minus">)
    end
  end
end
