# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.AttachmentTest do
  use VarselWeb.ConnCase, async: true

  import Phoenix.LiveViewTest
  import Varsel.Fixtures

  alias AshAuthentication.Plug.Helpers, as: AuthPlug
  alias Varsel.Cases
  alias Varsel.Cases.Attachment.Upload
  alias VarselWeb.AttachmentDownload

  defp log_in(conn, user) do
    conn
    |> init_test_session(%{})
    |> AuthPlug.store_in_session(user)
  end

  defp upload(filename, data), do: %Upload{filename: filename, content_type: "text/plain", data: data}

  defp comment_with(poc, files) do
    case_record = open_case(poc)

    comment =
      Cases.post_case_comment!(%{case_id: case_record.id, body: "Files.", attachments: files},
        actor: poc,
        load: [:attachments]
      )

    {case_record, comment}
  end

  describe "the report form" do
    test "submits the picked files with the report and opens its Reports tab", %{conn: conn} do
      reporter = register_user("attachment_live_reporter")
      {:ok, lv, _html} = conn |> log_in(reporter) |> live(~p"/report/new")

      lv
      |> file_input("#vulnerability-report-form", :attachments, [
        %{name: "trace.txt", content: "stack trace", type: "text/plain"}
      ])
      |> render_upload("trace.txt")

      lv
      |> form("#vulnerability-report-form", %{
        "form" => %{
          "summary" => "a bug",
          "report_body" => "It breaks.",
          "confirms_criteria" => "true",
          "confirms_in_scope" => "true"
        }
      })
      |> render_submit()

      {path, _flash} = assert_redirect(lv)
      {:ok, reports, _html} = conn |> log_in(reporter) |> live(path)

      assert has_element?(reports, "li", "trace.txt")
      assert render(reports) =~ "may be dangerous"
    end
  end

  describe "the comment form" do
    test "posts the picked files with the comment", %{conn: conn} do
      poc = register_user("attachment_live_poc", :poc)
      case_record = open_case(poc)
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/comments")

      files =
        file_input(lv, "#case-comment-form", :attachments, [
          %{name: "a.txt", content: "first", type: "text/plain"},
          %{name: "b.txt", content: "second", type: "text/plain"}
        ])

      render_upload(files, "a.txt")
      render_upload(files, "b.txt")

      lv |> form("#case-comment-form", %{"form" => %{"body" => "Two logs."}}) |> render_submit()

      assert [%{attachments: attachments}] =
               Cases.list_case_comments!(case_record.id, actor: poc, load: [:attachments])

      assert ["a.txt", "b.txt"] = attachments |> Enum.map(& &1.filename) |> Enum.sort()
      assert has_element?(lv, "button", "Download all")
    end

    test "offers no file input to a user without a role whose attachment limit is used up", %{
      conn: conn
    } do
      {reporter, case_record} = reported_case()
      use_up("case_comment:attachments:user:#{reporter.id}", to_timeout(hour: 1), 10)

      {:ok, lv, _html} = conn |> log_in(reporter) |> live(~p"/cases/#{case_record.id}/comments")

      refute has_element?(lv, "#case-comment-form input[type=file]")
      assert has_element?(lv, "#case-comment-attachments-limited")

      lv |> form("#case-comment-form", %{"form" => %{"body" => "Text only."}}) |> render_submit()

      assert [%{body: "Text only."}] = Cases.list_case_comments!(case_record.id, actor: reporter)
      assert has_element?(lv, "[id^=comment-]", "Text only.")
    end

    test "says so when the attachment limit runs out while the form is open", %{conn: conn} do
      {reporter, case_record} = reported_case()
      {:ok, lv, _html} = conn |> log_in(reporter) |> live(~p"/cases/#{case_record.id}/comments")

      lv
      |> file_input("#case-comment-form", :attachments, [
        %{name: "a.txt", content: "first", type: "text/plain"}
      ])
      |> render_upload("a.txt")

      use_up("case_comment:attachments:user:#{reporter.id}", to_timeout(hour: 1), 10)
      lv |> form("#case-comment-form", %{"form" => %{"body" => "A log."}}) |> render_submit()

      assert has_element?(lv, "#case-comment-form-error", "Limit of 10 per 1h reached")
      assert has_element?(lv, "#case-comment-attachments-limited")
    end

    test "offers no comment form to a user without a role whose comment limit is used up", %{
      conn: conn
    } do
      {reporter, case_record} = reported_case()
      use_up("case_comment:post:user:#{reporter.id}", to_timeout(minute: 15), 15)

      {:ok, lv, _html} = conn |> log_in(reporter) |> live(~p"/cases/#{case_record.id}/comments")

      assert has_element?(lv, "#case-comment-limited")
      refute has_element?(lv, "#case-comment-form")
    end
  end

  defp reported_case do
    register_user("attachment_limit_bootstrap_poc", :poc)
    reporter = register_user("attachment_limit_reporter")

    case_record =
      Cases.submit_vulnerability_report!(
        %{
          report_json: %{"report" => "Bad."},
          summary: "a bug",
          confirms_criteria: true,
          confirms_in_scope: true
        },
        actor: reporter
      )

    {reporter, case_record}
  end

  defp use_up(key, per, limit), do: Varsel.Hammer.hit(key, per, limit, limit)

  describe "the case page" do
    test "links from a comment in the rail to its files on the Comments tab", %{conn: conn} do
      poc = register_user("attachment_rail_poc", :poc)
      {case_record, comment} = comment_with(poc, [upload("a.txt", "a"), upload("b.txt", "b")])
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}")

      href = ~p"/cases/#{case_record.id}/comments#comment-#{comment.id}"

      assert has_element?(
               lv,
               "#rail-comment-#{comment.id}-attachments-link[href='#{href}']",
               "2 attachments"
             )

      refute has_element?(lv, "#rail-comment-#{comment.id}-attachments")
    end
  end

  describe "downloading" do
    test "the button hands out a link that serves the file as a download", %{conn: conn} do
      poc = register_user("attachment_download_poc", :poc)
      {case_record, %{attachments: [attachment]}} = comment_with(poc, [upload("log.txt", "boom")])
      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/comments")

      lv |> element("button[phx-value-attachment_id='#{attachment.id}']") |> render_click()
      assert_push_event(lv, "attachment_download", %{url: url})

      conn = conn |> log_in(poc) |> get(url)

      assert response(conn, 200) == "boom"
      assert get_resp_header(conn, "content-type") == ["application/octet-stream"]
      assert [disposition] = get_resp_header(conn, "content-disposition")
      assert disposition =~ ~s(attachment; filename="log.txt")
      assert get_resp_header(conn, "x-content-type-options") == ["nosniff"]
      assert get_resp_header(conn, "content-security-policy") == ["default-src 'none'; sandbox"]
      assert get_resp_header(conn, "cache-control") == ["no-store"]
      assert render(lv) =~ "log.txt"
    end

    test "download all serves every file of the comment as one ZIP", %{conn: conn} do
      poc = register_user("attachment_zip_poc", :poc)

      {case_record, comment} =
        comment_with(poc, [
          upload("../evil.txt", "one"),
          upload("same.txt", "two"),
          upload("same.txt", "three")
        ])

      {:ok, lv, _html} = conn |> log_in(poc) |> live(~p"/cases/#{case_record.id}/comments")

      lv |> element("button[phx-value-subject_id='#{comment.id}']") |> render_click()
      assert_push_event(lv, "attachment_download", %{url: url})

      conn = conn |> log_in(poc) |> get(url)

      assert {:ok, entries} = :zip.unzip(response(conn, 200), [:memory])

      assert Enum.sort(entries) == [
               {~c"_evil.txt", "one"},
               {~c"same (2).txt", "three"},
               {~c"same.txt", "two"}
             ]

      assert render(lv) =~ "Download all"
    end

    test "a link serves only the user it was made for", %{conn: conn} do
      poc = register_user("attachment_link_poc", :poc)
      other_poc = register_user("attachment_link_other", :poc)
      {_case, %{attachments: [attachment]}} = comment_with(poc, [upload("log.txt", "boom")])
      url = AttachmentDownload.link_path({:attachment, attachment.id}, poc.id)

      assert conn |> log_in(other_poc) |> get(url) |> response(403)

      assert conn
             |> log_in(poc)
             |> get(~p"/attachments/#{attachment.id}/download")
             |> response(403)

      assert conn |> get(url) |> redirected_to() =~ "/sign-in"
    end

    test "a link stops serving once its holder may no longer read the file", %{conn: conn} do
      poc = register_user("attachment_access_poc", :poc)
      supporter = register_user("attachment_access_supporter", :supporter)
      {_case, %{attachments: [attachment]}} = comment_with(poc, [upload("log.txt", "boom")])
      url = AttachmentDownload.link_path({:attachment, attachment.id}, supporter.id)

      assert conn |> log_in(supporter) |> get(url) |> response(403)
    end
  end
end
