# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.McpTest do
  use VarselWeb.ConnCase, async: true

  import Varsel.Fixtures
  import Varsel.Test.GitHubAdvisoryFixtures

  alias AshAuthentication.Oauth2Server.Jwt
  alias Varsel.Cases
  alias Varsel.Cases.Attachment.Upload
  alias Varsel.Cases.GitHubAdvisoryLink
  alias Varsel.CVE.CveRecord
  alias Varsel.Test.GitHubApi
  alias Varsel.Test.GitHubApp

  @year Date.utc_today().year
  @hex_url "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
  @advisory_tools ~w(open_case_from_github_advisory get_case_github_advisory
                     link_github_advisory unlink_github_advisory
                     refresh_github_advisory_link pull_github_advisory)

  defp mcp(conn, method, params \\ %{}) do
    conn
    |> put_req_header("content-type", "application/json")
    |> put_req_header("accept", "application/json")
    |> post("/mcp", Jason.encode!(%{jsonrpc: "2.0", id: 1, method: method, params: params}))
  end

  defp mint_access_token(user, scope \\ "mcp", resource \\ :mcp) do
    {:ok, token, _claims} =
      Jwt.mint(Varsel.Oauth2Server,
        sub: user.id,
        client_id: "test-client",
        scope: scope,
        audience: Varsel.Oauth2Server.resource_url(resource)
      )

    token
  end

  test "anonymous requests are rejected with the OAuth discovery challenge", %{conn: conn} do
    conn = mcp(conn, "tools/list")

    assert response(conn, 401)

    assert [challenge] = get_resp_header(conn, "www-authenticate")

    assert challenge =~
             ~s|resource_metadata="http://localhost:4002/.well-known/oauth-protected-resource/mcp"|
  end

  test "an invalid bearer token is rejected", %{conn: conn} do
    conn =
      conn
      |> put_req_header("authorization", "Bearer not-a-valid-token")
      |> mcp("tools/list")

    assert response(conn, 401)
  end

  test "a supporter's tools/list shows the public tools but hides lifecycle tools", %{conn: conn} do
    supporter = register_user("supporter", :supporter)
    {_api_key, plaintext} = create_api_key(supporter)

    body =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/list")
      |> response(200)

    for tool <- ~w(list_cves get_cve search_cves validate_cve_record list_weaknesses
                   list_attack_patterns list_osv_records) do
      assert body =~ tool
    end

    refute body =~ "assign_cve"
    refute body =~ "set_user_role"
  end

  # The router serves only the tools it lists, so a tool a domain defines but
  # the router omits is silently missing. Presence also guards the empty-input
  # permission probe: when an action's validation crashes on it, AshAi
  # swallows the error and hides the tool.
  test "a POC's tools/list includes every tool the domains define", %{conn: conn} do
    poc = register_user("poc", :poc)
    {_api_key, plaintext} = create_api_key(poc)

    %{"result" => %{"tools" => tools}} =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/list")
      |> json_response(200)

    defined =
      for domain <- Application.fetch_env!(:varsel, :ash_domains),
          tool <- AshAi.Info.tools(domain),
          do: Atom.to_string(tool.name)

    assert defined -- Enum.map(tools, & &1["name"]) == []
  end

  test "propose_affected_package_change names the fields it sets and files a proposal", %{
    conn: conn
  } do
    poc = register_user("poc", :poc)
    {_api_key, plaintext} = create_api_key(poc)
    case_record = open_case(poc)
    package = add_affected_package(poc, case_record)

    %{"result" => %{"tools" => tools}} =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/list")
      |> json_response(200)

    assert %{
             "inputSchema" => %{
               "properties" => %{"input" => %{"properties" => %{"field" => field}}}
             }
           } =
             Enum.find(tools, &(&1["name"] == "propose_affected_package_change"))

    assert "repo_url" in field["enum"]
    assert "program_files" in field["enum"]

    %{"id" => proposal_id} =
      conn
      |> tool_call(plaintext, "propose_affected_package_change", %{
        input: %{
          case_id: case_record.id,
          target_id: package.id,
          field: "product",
          value: "acme_core"
        }
      })
      |> tool_result()

    assert %{
             target: :affected_package,
             field_name: "product",
             proposed_value: %{"value" => "acme_core"}
           } =
             Cases.get_case_proposal!(proposal_id, actor: poc)
  end

  # The link's policy decides on the case a changeset names. The probe names
  # none, and the tool has to stay listed for the roles that may link.
  test "a supporter's tools/list carries the advisory tools once they work a case", %{conn: conn} do
    poc = register_user("poc", :poc)
    supporter = register_user("supporter", :supporter)
    {_api_key, plaintext} = create_api_key(supporter)
    case_record = open_case(poc)
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

    names = tool_names(conn, plaintext)

    for tool <- @advisory_tools do
      assert tool in names
    end
  end

  test "a maintainer's tools/list carries the advisory link tools", %{conn: conn} do
    poc = register_user("poc", :poc)
    maintainer = register_user("maintainer")
    {_api_key, plaintext} = create_api_key(maintainer)
    case_record = open_case(poc)

    Cases.assign_case_user!(
      %{case_id: case_record.id, user_id: maintainer.id, role: :maintainer},
      actor: poc
    )

    names = tool_names(conn, plaintext)

    assert "link_github_advisory" in names
    assert "pull_github_advisory" in names
  end

  test "a role-less user's tools/list carries no advisory write", %{conn: conn} do
    register_user("bootstrap_poc")
    nobody = register_user("nobody")
    {_api_key, plaintext} = create_api_key(nobody)

    names = tool_names(conn, plaintext)

    for tool <- ~w(open_case_from_github_advisory link_github_advisory
                   unlink_github_advisory pull_github_advisory) do
      refute tool in names
    end
  end

  describe "the advisory tools" do
    setup do
      GitHubApi.stub_advisory(hex_advisory())
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      GitHubApp.seed_installation(%{id: 7, account: "acme", repository_selection: :selected},
        repositories: ["acme/acme_lib"],
        token: "ghs_acme_lib"
      )

      poc = register_user("poc", :poc)
      GitHubApp.seed_user_installations(poc, [7])
      {_api_key, plaintext} = create_api_key(poc)

      %{poc: poc, plaintext: plaintext}
    end

    test "open_case_from_github_advisory opens a linked case", %{
      conn: conn,
      poc: poc,
      plaintext: plaintext
    } do
      row =
        conn
        |> tool_call(plaintext, "open_case_from_github_advisory", %{
          input: %{advisory_url: @hex_url}
        })
        |> tool_result()

      assert %{"id" => id, "title" => "Header injection in acme_lib", "state" => "draft"} = row
      assert row["url"] == VarselWeb.Endpoint.url() <> "/cases/#{id}"

      case_record = Cases.get_case!(id, actor: poc, load: [github_advisory_link: [:ghsa_id]])
      assert case_record.github_advisory_link.ghsa_id == "GHSA-2cfg-hjmp-qrvw"
    end

    test "get_case_github_advisory answers the link and the diff rows", %{
      conn: conn,
      poc: poc,
      plaintext: plaintext
    } do
      case_record = open_case(poc, %{title: "Working title"})
      link_advisory!(case_record, poc)

      row =
        conn
        |> tool_call(plaintext, "get_case_github_advisory", %{case_id: case_record.id})
        |> tool_result()

      assert %{"case_id" => case_id, "ghsa_id" => "GHSA-2cfg-hjmp-qrvw", "diff" => rows} = row
      assert case_id == case_record.id
      refute Map.has_key?(row, "advisory")

      assert %{
               "field" => "title",
               "ours" => "Working title",
               "theirs" => "Header injection in acme_lib",
               "status" => "differs"
             } = Enum.find(rows, &(&1["field"] == "title"))

      assert %{"field" => "affected", "package" => "erlang/acme_lib", "status" => "theirs_only"} =
               Enum.find(rows, &(&1["field"] == "affected"))
    end

    test "get_case_github_advisory finds nothing for an unlinked case", %{
      conn: conn,
      poc: poc,
      plaintext: plaintext
    } do
      case_record = open_case(poc)

      assert %{"isError" => true} =
               conn
               |> tool_call(plaintext, "get_case_github_advisory", %{case_id: case_record.id})
               |> Map.fetch!("result")
    end

    test "pull_github_advisory takes the fields onto the case", %{
      conn: conn,
      poc: poc,
      plaintext: plaintext
    } do
      case_record = open_case(poc, %{title: "Working title"})
      link_advisory!(case_record, poc)

      row =
        conn
        |> tool_call(plaintext, "pull_github_advisory", %{
          case_id: case_record.id,
          input: %{fields: ["title"]}
        })
        |> tool_result()

      assert %{"field" => "title", "status" => "same"} =
               Enum.find(row["diff"], &(&1["field"] == "title"))

      assert Cases.get_case!(case_record.id, actor: poc).title == "Header injection in acme_lib"
    end

    test "link_github_advisory is refused for a supporter off the case", %{
      conn: conn,
      poc: poc
    } do
      case_record = open_case(poc)
      supporter = register_user("supporter", :supporter)
      # The tool is listed for whoever may link on some case.
      worked = open_case(poc, %{title: "Worked"})
      Cases.assign_case_user!(%{case_id: worked.id, user_id: supporter.id}, actor: poc)
      GitHubApp.seed_user_installations(supporter, [7])
      {_api_key, plaintext} = create_api_key(supporter)
      GitHubApi.stub_advisory(hex_advisory())

      assert %{"isError" => true, "content" => [%{"text" => text}]} =
               conn
               |> tool_call(plaintext, "link_github_advisory", %{
                 input: %{case_id: case_record.id, advisory_url: @hex_url}
               })
               |> Map.fetch!("result")

      assert text =~ "forbidden"
      assert Ash.read!(GitHubAdvisoryLink, authorize?: false) == []
    end
  end

  defp tool_names(conn, plaintext) do
    body =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/list")
      |> json_response(200)

    Enum.map(body["result"]["tools"], & &1["name"])
  end

  defp tool_call(conn, plaintext, name, arguments) do
    conn
    |> put_req_header("authorization", "Bearer " <> plaintext)
    |> mcp("tools/call", %{name: name, arguments: arguments})
    |> json_response(200)
  end

  defp resource_read(conn, plaintext, uri) do
    conn
    |> put_req_header("authorization", "Bearer " <> plaintext)
    |> mcp("resources/read", %{uri: uri})
    |> json_response(200)
  end

  defp tool_result(body) do
    assert %{"result" => %{"content" => [%{"text" => text}]} = result} = body
    refute result["isError"], text

    Jason.decode!(text)
  end

  defp link_advisory!(case_record, actor) do
    Cases.link_github_advisory!(%{case_id: case_record.id, advisory_url: @hex_url}, actor: actor)
  end

  test "public tools work with an API key", %{conn: conn} do
    supporter = register_user("supporter", :supporter)
    {_api_key, plaintext} = create_api_key(supporter)
    published_cve_record("CVE-#{@year}-4001", "Published thing")

    body =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/call", %{name: "list_cves", arguments: %{}})
      |> response(200)

    assert body =~ "CVE-#{@year}-4001"
  end

  test "lifecycle tools are rejected without authentication", %{conn: conn} do
    record = reserved_cve_record("CVE-#{@year}-4002")

    conn = mcp(conn, "tools/call", %{name: "assign_cve", arguments: %{id: record.id}})

    assert response(conn, 401)
    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved
  end

  test "lifecycle tools work with a POC API key", %{conn: conn} do
    poc = register_user("poc", :poc)
    {_api_key, plaintext} = create_api_key(poc)
    record = reserved_cve_record("CVE-#{@year}-4002")

    conn
    |> put_req_header("authorization", "Bearer " <> plaintext)
    |> mcp("tools/call", %{name: "assign_cve", arguments: %{id: record.id}})

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
  end

  test "the case tools link to the case page", %{conn: conn} do
    poc = register_user("poc", :poc)
    {_api_key, plaintext} = create_api_key(poc)

    assert %{"id" => id, "url" => url} =
             conn
             |> tool_call(plaintext, "open_case", %{input: %{title: "Header injection"}})
             |> tool_result()

    assert url == VarselWeb.Endpoint.url() <> "/cases/#{id}"

    for tool <- ["get_case", "list_cases"] do
      assert %{"results" => [%{"url" => ^url}]} =
               conn |> tool_call(plaintext, tool, %{filter: %{id: %{eq: id}}}) |> tool_result()
    end
  end

  test "grant_case_access replies with the case's membership, not its body", %{conn: conn} do
    GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

    GitHubApi.stub(fn conn ->
      Req.Test.json(conn, %{"login" => "octocat", "email" => "octocat@example.com"})
    end)

    poc = register_user("poc", :poc)
    {_api_key, plaintext} = create_api_key(poc)
    case_record = open_case(poc)

    body =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/call", %{
        name: "grant_case_access",
        arguments: %{id: case_record.id, input: %{strategy: "github", username: "octocat"}}
      })
      |> json_response(200)

    assert %{"result" => %{"content" => [%{"text" => text}]}} = body
    row = Jason.decode!(text)

    assert Enum.sort(Map.keys(row)) == ~w(assignments id invites)
    assert [%{"username" => "octocat"}] = row["invites"]
  end

  test "lifecycle tools work with an OAuth access token", %{conn: conn} do
    poc = register_user("poc", :poc)
    record = reserved_cve_record("CVE-#{@year}-4003")

    conn
    |> put_req_header("authorization", "Bearer " <> mint_access_token(poc))
    |> mcp("tools/call", %{name: "assign_cve", arguments: %{id: record.id}})

    assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
  end

  test "submit_vulnerability_report is rate limited for users without a role", %{conn: conn} do
    # The first-ever user auto-becomes POC; the reporter must stay unroled.
    register_user("bootstrap_poc")
    reporter = register_user("reporter")
    {_api_key, plaintext} = create_api_key(reporter)

    Varsel.Hammer.hit(
      "vulnerability_report:submit:user:#{reporter.id}",
      to_timeout(day: 1),
      25,
      25
    )

    body =
      conn
      |> put_req_header("authorization", "Bearer " <> plaintext)
      |> mcp("tools/call", %{
        name: "submit_vulnerability_report",
        arguments: %{
          input: %{
            report_json: %{"x" => 1},
            summary: "a bug",
            confirms_criteria: true,
            confirms_in_scope: true
          }
        }
      })
      |> json_response(200)

    assert %{"result" => %{"isError" => true, "content" => [%{"text" => text}]}} = body
    assert text =~ "Rate limit exceeded"

    assert Ash.read!(Varsel.Cases.VulnerabilityReport, authorize?: false) == []
  end

  test "submit_vulnerability_report takes files in base64, and get_attachment hands them back", %{
    conn: conn
  } do
    register_user("bootstrap_poc")
    reporter = register_user("reporter")
    {_api_key, plaintext} = create_api_key(reporter)

    assert %{"result" => %{"tools" => tools}} =
             conn
             |> put_req_header("authorization", "Bearer " <> plaintext)
             |> mcp("tools/list")
             |> json_response(200)

    assert %{
             "inputSchema" => %{
               "properties" => %{"input" => %{"properties" => %{"attachments" => schema}}}
             }
           } =
             Enum.find(tools, &(&1["name"] == "submit_vulnerability_report"))

    assert %{"items" => %{"properties" => %{"content_base64" => _, "filename" => _}}} = schema

    %{"id" => case_id} =
      conn
      |> tool_call(plaintext, "submit_vulnerability_report", %{
        input: %{
          report_body: "It breaks.",
          summary: "a bug",
          confirms_criteria: true,
          confirms_in_scope: true,
          attachments: [
            %{
              filename: "poc.txt",
              content_type: "text/plain",
              content_base64: Base.encode64("boom")
            }
          ]
        }
      })
      |> tool_result()

    %{vulnerability_reports: [%{attachments: [attachment]}]} =
      Cases.get_case!(case_id, actor: reporter, load: [vulnerability_reports: [:attachments]])

    uri = "eef-cna://attachments/#{attachment.id}"

    assert %{
             "filename" => "poc.txt",
             "byte_size" => 4,
             "content_base64" => "Ym9vbQ==",
             "mcp_uri" => ^uri
           } =
             conn |> tool_call(plaintext, "get_attachment", %{id: attachment.id}) |> tool_result()

    assert %{"result" => %{"contents" => [item]}} = resource_read(conn, plaintext, uri)

    assert %{
             "uri" => ^uri,
             "mimeType" => "text/plain",
             "text" => "boom",
             "_meta" => %{"filename" => "poc.txt", "sha256" => sha256}
           } = item

    assert sha256 == attachment.sha256
  end

  test "attachment resources serve a comment's files to the case's readers only", %{conn: conn} do
    poc = register_user("poc", :poc)
    supporter = register_user("supporter", :supporter)
    {_api_key, poc_token} = create_api_key(poc)
    {_api_key, supporter_token} = create_api_key(supporter)
    case_record = open_case(poc)
    png = <<137, 80, 78, 71, 13, 10, 26, 10>>

    comment =
      Cases.post_case_comment!(
        %{
          case_id: case_record.id,
          body: "Two files.",
          attachments: [
            %Upload{filename: "a.png", content_type: "image/png", data: png},
            %Upload{
              filename: "b.svg",
              content_type: "Image/SVG+XML; charset=utf-8",
              data: "<svg/>"
            }
          ]
        },
        actor: poc,
        load: [:attachments]
      )

    assert %{"result" => %{"resourceTemplates" => templates}} =
             conn
             |> put_req_header("authorization", "Bearer " <> poc_token)
             |> mcp("resources/templates/list")
             |> json_response(200)

    assert Enum.sort(Enum.map(templates, & &1["uriTemplate"])) == [
             "eef-cna://attachments/{id}",
             "eef-cna://comments/{comment_id}/attachments",
             "eef-cna://reports/{vulnerability_report_id}/attachments"
           ]

    comment_uri = "eef-cna://comments/#{comment.id}/attachments"

    assert %{"result" => %{"contents" => items}} = resource_read(conn, poc_token, comment_uri)

    assert [
             %{
               "mimeType" => "image/png",
               "blob" => png_blob,
               "_meta" => %{"filename" => "a.png"}
             },
             %{
               "mimeType" => "application/octet-stream",
               "blob" => svg_blob,
               "_meta" => %{"filename" => "b.svg"}
             }
           ] = Enum.sort_by(items, & &1["_meta"]["filename"])

    assert Base.decode64!(png_blob) == png
    assert Base.decode64!(svg_blob) == "<svg/>"

    [attachment | _] = comment.attachments

    for uri <- [comment_uri, "eef-cna://attachments/#{attachment.id}"] do
      assert %{"error" => %{"message" => "Resource not found"}} =
               resource_read(conn, supporter_token, uri)
    end
  end

  test "a token without the mcp scope is rejected with insufficient_scope", %{conn: conn} do
    poc = register_user("poc", :poc)

    conn =
      conn
      |> put_req_header("authorization", "Bearer " <> mint_access_token(poc, "gql"))
      |> mcp("tools/list")

    assert response(conn, 403)
    assert [challenge] = get_resp_header(conn, "www-authenticate")
    assert challenge =~ ~s|error="insufficient_scope"|
    assert challenge =~ ~s|scope="mcp"|
  end

  test "a token for the GraphQL resource is rejected", %{conn: conn} do
    poc = register_user("poc", :poc)

    conn =
      conn
      |> put_req_header("authorization", "Bearer " <> mint_access_token(poc, "mcp", :gql))
      |> mcp("tools/list")

    assert response(conn, 401)
  end
end
