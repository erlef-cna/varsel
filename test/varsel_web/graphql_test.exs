# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0
defmodule VarselWeb.GraphqlTest do
  use VarselWeb.ConnCase, async: true

  import Varsel.Fixtures

  alias AshAuthentication.Oauth2Server.Jwt
  alias Plug.Conn.Unfetched
  alias Varsel.CVE.CveRecord
  alias Varsel.SystemMessages.SystemMessage

  @year Date.utc_today().year

  defp gql(conn, query, variables \\ %{}) do
    conn
    |> post("/gql", %{"query" => query, "variables" => variables})
    |> json_response(200)
  end

  defp with_api_key(conn, user) do
    {_api_key, plaintext} = create_api_key(user)
    put_req_header(conn, "authorization", "Bearer " <> plaintext)
  end

  defp with_oauth_token(conn, user, scope \\ "gql", resource \\ :gql) do
    {:ok, token, _claims} =
      Jwt.mint(Varsel.Oauth2Server,
        sub: user.id,
        client_id: "test-client",
        scope: scope,
        audience: Varsel.Oauth2Server.resource_url(resource)
      )

    put_req_header(conn, "authorization", "Bearer " <> token)
  end

  describe "a multipart body" do
    @boundary "varsel-test-boundary"

    defp multipart_post(conn, path) do
      body =
        Enum.join(
          [
            "--#{@boundary}",
            ~s(content-disposition: form-data; name="query"),
            "",
            "{ __typename }",
            "--#{@boundary}",
            ~s(content-disposition: form-data; name="upload"; filename="payload.txt"),
            "content-type: text/plain",
            "",
            "file content",
            "--#{@boundary}--",
            ""
          ],
          "\r\n"
        )

      conn
      |> put_req_header("content-type", "multipart/form-data; boundary=#{@boundary}")
      |> post(path, body)
    end

    test "is not parsed, so an anonymous request stores no file", %{conn: conn} do
      conn = multipart_post(conn, "/gql")

      assert %Unfetched{aspect: :body_params} = conn.body_params
      assert conn.params == %{}
      assert response(conn, 401)
    end

    test "is parsed for a signed-in caller", %{conn: conn} do
      conn = conn |> with_api_key(register_user("gql_multipart", :poc)) |> multipart_post("/gql")

      assert %{"query" => "{ __typename }", "upload" => %Plug.Upload{filename: "payload.txt"}} =
               conn.params

      assert %{"data" => %{"__typename" => "RootQueryType"}} = json_response(conn, 200)
    end

    test "carries a comment's attachments, served back in base64", %{conn: conn} do
      poc = register_user("gql_attachment_poc", :poc)
      case_record = open_case(poc)

      mutation = """
      mutation($input: CreateCaseCommentInput!) {
        createCaseComment(input: $input) {
          result { attachments { filename byteSize contentBase64 } }
          errors { message }
        }
      }
      """

      variables =
        Jason.encode!(%{
          "input" => %{"caseId" => case_record.id, "body" => "Log.", "attachments" => ["log"]}
        })

      body =
        Enum.join(
          [
            "--#{@boundary}",
            ~s(content-disposition: form-data; name="query"),
            "",
            mutation,
            "--#{@boundary}",
            ~s(content-disposition: form-data; name="variables"),
            "",
            variables,
            "--#{@boundary}",
            ~s(content-disposition: form-data; name="log"; filename="log.txt"),
            "content-type: text/plain",
            "",
            "boom",
            "--#{@boundary}--",
            ""
          ],
          "\r\n"
        )

      response =
        conn
        |> with_api_key(poc)
        |> put_req_header("content-type", "multipart/form-data; boundary=#{@boundary}")
        |> post("/gql", body)
        |> json_response(200)

      assert %{
               "data" => %{
                 "createCaseComment" => %{
                   "errors" => [],
                   "result" => %{
                     "attachments" => [
                       %{"filename" => "log.txt", "byteSize" => 4, "contentBase64" => "Ym9vbQ=="}
                     ]
                   }
                 }
               }
             } = response
    end

    test "is not parsed on a browser route", %{conn: conn} do
      conn = multipart_post(conn, "/report")

      assert %Unfetched{aspect: :body_params} = conn.body_params
    end
  end

  describe "a session token as bearer" do
    test "is refused with the challenge", %{conn: conn} do
      poc = register_user("gql_session_poc", :poc)
      {:ok, token, _claims} = AshAuthentication.Jwt.token_for_user(poc, %{})

      conn =
        conn
        |> put_req_header("authorization", "Bearer " <> token)
        |> post("/gql", %{"query" => "{ listAllCves { results { cveId } } }"})

      assert response(conn, 401)
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ "resource_metadata="
    end
  end

  describe "anonymous requests" do
    test "are rejected with the OAuth discovery challenge", %{conn: conn} do
      conn = post(conn, "/gql", %{"query" => "{ listPublishedCves { results { cveId } } }"})

      assert response(conn, 401)
      assert [challenge] = get_resp_header(conn, "www-authenticate")

      assert challenge =~
               ~s|resource_metadata="http://localhost:4002/.well-known/oauth-protected-resource/gql"|
    end

    test "cannot execute mutations", %{conn: conn} do
      record = reserved_cve_record("CVE-#{@year}-3002")

      conn =
        post(conn, "/gql", %{
          "query" => "mutation($id: ID!) { assignCve(id: $id) { result { id } }}",
          "variables" => %{"id" => record.id}
        })

      assert response(conn, 401)
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved
    end
  end

  describe "API-key authenticated POC" do
    test "listPublishedCves returns published records only", %{conn: conn} do
      poc = register_user("poc", :poc)
      published_cve_record("CVE-#{@year}-3001", "Published thing")

      body =
        conn
        |> with_api_key(poc)
        |> gql("{ listPublishedCves { results { cveId title } } }")

      assert body["data"]["listPublishedCves"]["results"] == [
               %{"cveId" => "CVE-#{@year}-3001", "title" => "Published thing"}
             ]
    end

    test "getCveRecord fetches a single record by its cveId", %{conn: conn} do
      poc = register_user("poc", :poc)
      published_cve_record("CVE-#{@year}-3001", "Published thing")

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          "query($id: String!) { getCveRecord(cveId: $id) { cveId title } }",
          %{"id" => "CVE-#{@year}-3001"}
        )

      assert body["data"]["getCveRecord"] == %{
               "cveId" => "CVE-#{@year}-3001",
               "title" => "Published thing"
             }
    end

    test "getCveRecord hides unpublished records from a non-POC", %{conn: conn} do
      register_user("bootstrap_poc", :poc)
      supporter = register_user("supporter", :supporter)
      reserved_cve_record("CVE-#{@year}-3002")

      body =
        conn
        |> with_api_key(supporter)
        |> gql(
          "query($id: String!) { getCveRecord(cveId: $id) { cveId } }",
          %{"id" => "CVE-#{@year}-3002"}
        )

      assert body["data"]["getCveRecord"] == nil
    end

    test "validateCveSchema validates the Json scalar input", %{conn: conn} do
      poc = register_user("poc", :poc)

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          "query($json: Json!) { validateCveSchema(cveJson: $json) { valid errors { message } } }",
          %{"json" => "{}"}
        )

      result = body["data"]["validateCveSchema"]
      assert result["valid"] == false
      assert result["errors"] != []
    end

    test "listAllCves includes unpublished records", %{conn: conn} do
      poc = register_user("poc", :poc)
      reserved_cve_record("CVE-#{@year}-3002")

      body =
        conn
        |> with_api_key(poc)
        |> gql("{ listAllCves { results { cveId state } } }")

      assert [%{"state" => "reserved"}] = body["data"]["listAllCves"]["results"]
    end

    test "assignCve transitions reserved to draft", %{conn: conn} do
      poc = register_user("poc", :poc)
      record = reserved_cve_record("CVE-#{@year}-3002")

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          "mutation($id: ID!) { assignCve(id: $id) { result { state } errors { message } } }",
          %{
            "id" => record.id
          }
        )

      assert body["data"]["assignCve"]["errors"] in [nil, []]
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
    end

    test "submitVulnerabilityReport is rate limited for users without a role", %{conn: conn} do
      # The first-ever user auto-becomes POC; the reporter must stay unroled.
      register_user("bootstrap_poc")
      reporter = register_user("reporter")

      Varsel.Hammer.hit(
        "vulnerability_report:submit:user:#{reporter.id}",
        to_timeout(day: 1),
        25,
        25
      )

      body =
        conn
        |> with_api_key(reporter)
        |> gql(
          """
          mutation($input: SubmitVulnerabilityReportInput!) {
            submitVulnerabilityReport(input: $input) { result { id } errors { message } }
          }
          """,
          %{
            "input" => %{
              "reportJson" => ~s({"x": 1}),
              "summary" => "a bug",
              "confirmsCriteria" => true,
              "confirmsInScope" => true
            }
          }
        )

      assert %{
               "data" => %{
                 "submitVulnerabilityReport" => %{
                   "result" => nil,
                   "errors" => [%{"message" => "Rate limit exceeded"}]
                 }
               }
             } = body

      assert Ash.read!(Varsel.Cases.VulnerabilityReport, authorize?: false) == []
    end

    test "proposeCaseAffectedPackageChange proposes one field of a package", %{conn: conn} do
      poc = register_user("gql_package_poc", :poc)
      case_record = open_case(poc)
      package = add_affected_package(poc, case_record)

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          """
          mutation($input: ProposeCaseAffectedPackageChangeInput!) {
            proposeCaseAffectedPackageChange(input: $input) {
              result { fieldName proposedValue }
              errors { message }
            }
          }
          """,
          %{
            "input" => %{
              "caseId" => case_record.id,
              "targetId" => package.id,
              "field" => "PLATFORMS",
              "value" => Jason.encode!(["linux"])
            }
          }
        )

      assert %{
               "data" => %{
                 "proposeCaseAffectedPackageChange" => %{
                   "errors" => [],
                   "result" => %{"fieldName" => "platforms", "proposedValue" => proposed}
                 }
               }
             } = body

      assert proposed == %{"value" => ["linux"]}
    end

    test "setUserRole updates a user's role", %{conn: conn} do
      poc = register_user("poc", :poc)
      alice = register_user("alice")

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          "mutation($id: ID!) { setUserRole(id: $id, input: {role: SUPPORTER}) { result { role } errors { message } } }",
          %{"id" => alice.id}
        )

      assert body["data"]["setUserRole"]["result"]["role"] == "SUPPORTER"
    end

    test "manages a pre-disclosure list and shares a case with it", %{conn: conn} do
      poc = register_user("poc", :poc)
      subscriber = register_user("subscriber")
      case_record = open_case(poc)
      conn = with_api_key(conn, poc)

      created =
        gql(
          conn,
          "mutation { createPredisclosureList(input: {name: \"Distributors\"}) { result { id name } errors { message } } }"
        )

      assert %{"id" => list_id, "name" => "Distributors"} =
               created["data"]["createPredisclosureList"]["result"]

      subscribed =
        gql(
          conn,
          "mutation($input: SubscribeToPredisclosureListInput!) { subscribeToPredisclosureList(input: $input) { result { id } errors { message } } }",
          %{"input" => %{"listId" => list_id, "userId" => subscriber.id}}
        )

      assert %{"id" => _id} = subscribed["data"]["subscribeToPredisclosureList"]["result"]

      shared =
        gql(
          conn,
          "mutation($id: ID!, $input: SetCasePredisclosureListsInput!) { setCasePredisclosureLists(id: $id, input: $input) { result { id } errors { message } } }",
          %{"id" => case_record.id, "input" => %{"listIds" => [list_id]}}
        )

      assert shared["data"]["setCasePredisclosureLists"]["result"]["id"] == case_record.id

      listed = gql(conn, "{ listPredisclosureLists { name subscriberCount caseCount } }")

      assert listed["data"]["listPredisclosureLists"] == [
               %{"name" => "Distributors", "subscriberCount" => 1, "caseCount" => 1}
             ]
    end

    test "a selector list takes and returns its maximum lead as an ISO 8601 duration", %{
      conn: conn
    } do
      poc = register_user("poc", :poc)

      body =
        conn
        |> with_api_key(poc)
        |> gql(
          "mutation($input: CreatePredisclosureListInput!) { createPredisclosureList(input: $input) { result { kind maxLead purlPatterns } errors { message } } }",
          %{
            "input" => %{
              "name" => "Acme",
              "kind" => "SELECTOR",
              "purlPatterns" => ["pkg:hex/acme*"],
              "maxLead" => "P14D"
            }
          }
        )

      assert body["data"]["createPredisclosureList"]["result"] == %{
               "kind" => "SELECTOR",
               "maxLead" => "P2W",
               "purlPatterns" => ["pkg:hex/acme*"]
             }
    end

    test "a supporter cannot create a pre-disclosure list", %{conn: base} do
      supporter = register_user("supporter", :supporter)

      body =
        base
        |> with_api_key(supporter)
        |> gql("mutation { createPredisclosureList(input: {name: \"Mine\"}) { result { id } errors { message } } }")

      assert body["data"]["createPredisclosureList"]["result"] == nil
      assert [_error | _rest] = body["data"]["createPredisclosureList"]["errors"]
    end
  end

  describe "OAuth-token authenticated POC" do
    test "listAllCves includes unpublished records", %{conn: conn} do
      poc = register_user("poc", :poc)
      reserved_cve_record("CVE-#{@year}-3002")

      body =
        conn
        |> with_oauth_token(poc)
        |> gql("{ listAllCves { results { cveId state } } }")

      assert [%{"state" => "reserved"}] = body["data"]["listAllCves"]["results"]
    end

    test "assignCve transitions reserved to draft", %{conn: conn} do
      poc = register_user("poc", :poc)
      record = reserved_cve_record("CVE-#{@year}-3002")

      body =
        conn
        |> with_oauth_token(poc)
        |> gql(
          "mutation($id: ID!) { assignCve(id: $id) { result { state } errors { message } } }",
          %{
            "id" => record.id
          }
        )

      assert body["data"]["assignCve"]["errors"] in [nil, []]
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
    end

    test "a token without the gql scope is rejected with insufficient_scope", %{conn: conn} do
      poc = register_user("poc", :poc)

      conn =
        conn
        |> with_oauth_token(poc, "mcp")
        |> post("/gql", %{"query" => "{ listAllCves { results { cveId } } }"})

      assert response(conn, 403)
      assert [challenge] = get_resp_header(conn, "www-authenticate")
      assert challenge =~ ~s|error="insufficient_scope"|
      assert challenge =~ ~s|scope="gql"|
    end

    test "a token for the MCP resource is rejected", %{conn: conn} do
      poc = register_user("poc", :poc)

      conn =
        conn
        |> with_oauth_token(poc, "gql", :mcp)
        |> post("/gql", %{"query" => "{ listAllCves { results { cveId } } }"})

      assert response(conn, 401)
    end

    test "an invalid bearer token is rejected", %{conn: conn} do
      conn =
        conn
        |> put_req_header("authorization", "Bearer not-a-valid-token")
        |> post("/gql", %{"query" => "{ listPublishedCves { results { cveId } } }"})

      assert response(conn, 401)
    end
  end

  describe "system messages" do
    test "listCurrentSystemMessages returns the open messages to a user without a role", %{
      conn: conn
    } do
      user = register_user("gql_message_reader")
      now = DateTime.utc_now(:second)
      lower = DateTime.shift(now, hour: -1)
      upper = DateTime.shift(now, hour: 1)

      Ash.Seed.seed!(SystemMessage, %{
        body: "Maintenance tonight",
        kind: :warning,
        shown_during: %Ash.Range{lower: lower, upper: upper}
      })

      Ash.Seed.seed!(SystemMessage, %{
        body: "Coming later",
        shown_during: %Ash.Range{lower: upper, upper: DateTime.shift(upper, hour: 1)}
      })

      body =
        conn
        |> with_api_key(user)
        |> gql("{ listCurrentSystemMessages { body kind shownDuring { lower upper } } }")

      assert body["data"]["listCurrentSystemMessages"] == [
               %{
                 "body" => "Maintenance tonight",
                 "kind" => "WARNING",
                 "shownDuring" => %{
                   "lower" => DateTime.to_iso8601(lower),
                   "upper" => DateTime.to_iso8601(upper)
                 }
               }
             ]
    end
  end
end
