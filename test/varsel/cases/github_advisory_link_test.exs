# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.GitHubAdvisoryLinkTest do
  @moduledoc """
  Linking a case to a GitHub advisory: what the link stores, the reference it
  adds, how it is refreshed and removed, what a pull takes onto the case and
  a push writes to GitHub, and who may do each.
  """

  use Varsel.DataCase, async: false

  import Varsel.Test.GitHubAdvisoryFixtures

  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Cases
  alias Varsel.Cases.GitHubAdvisoryLink
  alias Varsel.Fixtures
  alias Varsel.Predisclosure
  alias Varsel.Test.GitHubApi
  alias Varsel.Test.GitHubApp

  @hex_url "https://github.com/acme/acme_lib/security/advisories/GHSA-2cfg-hjmp-qrvw"
  @vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"

  setup do
    poc = Fixtures.register_user("link_poc", :poc)
    GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

    GitHubApp.seed_installation(%{id: 7, account: "acme", repository_selection: :selected},
      repositories: ["acme/acme_lib"],
      token: "ghs_acme_lib"
    )

    GitHubApp.seed_user_installations(poc, [7])
    GitHubApi.stub_advisory(hex_advisory())

    %{poc: poc, case: Fixtures.open_case(poc, %{title: "Header injection in acme_lib"})}
  end

  defp link!(case_record, actor, url \\ @hex_url) do
    Cases.link_github_advisory!(%{case_id: case_record.id, advisory_url: url}, actor: actor)
  end

  defp link(case_record, actor, url \\ @hex_url) do
    Cases.link_github_advisory(%{case_id: case_record.id, advisory_url: url}, actor: actor)
  end

  defp references(case_record, actor) do
    Cases.get_case!(case_record.id, actor: actor, load: [:references]).references
  end

  defp derived_references(case_record, actor) do
    Cases.get_case!(case_record.id, actor: actor, load: [:derived_references]).derived_references
  end

  defp approve!(case_record, poc) do
    case_record |> Cases.request_case_review!(actor: poc) |> Cases.approve_case!(actor: poc)
  end

  defp stub_github_unreachable do
    GitHubApi.stub(fn _conn -> flunk("GitHub was contacted before the caller was refused") end)
  end

  test "links the advisory, which leads the rendered references without being stored", %{
    poc: poc,
    case: case_record
  } do
    link = link!(case_record, poc)

    assert link.ghsa_id == "GHSA-2cfg-hjmp-qrvw"
    assert {link.owner, link.repo} == {"acme", "acme_lib"}
    assert link.state == :draft
    assert link.title == "Header injection in acme_lib"
    assert link.cve_id == nil
    assert link.advisory["summary"] == "Header injection in acme_lib"
    assert DateTime.diff(DateTime.utc_now(), link.fetched_at) < 5

    assert references(case_record, poc) == []

    assert [%{url: @hex_url, tags: ["vendor-advisory", "related"]} | _rest] =
             derived_references(case_record, poc)
  end

  test "a stored reference carrying the advisory stays the stored one", %{
    poc: poc,
    case: case_record
  } do
    Cases.add_case_reference!(
      %{case_id: case_record.id, url: @hex_url, tags: ["vendor-advisory"]},
      actor: poc
    )

    link!(case_record, poc)

    assert [%{tags: ["vendor-advisory"]}] = references(case_record, poc)
    refute Enum.any?(derived_references(case_record, poc), &(&1.url == @hex_url))
  end

  test "one advisory per case, one case per advisory", %{poc: poc, case: case_record} do
    link!(case_record, poc)

    assert {:error, %Invalid{errors: [%{field: :advisory_url}]}} = link(case_record, poc)

    other = Fixtures.open_case(poc, %{title: "Another case"})

    assert {:error, %Invalid{errors: [%{field: :advisory_url}]}} = link(other, poc)
  end

  test "a bare GHSA id links the global database entry and refreshes it there", %{
    poc: poc,
    case: case_record
  } do
    test_pid = self()

    GitHubApi.stub(fn conn ->
      send(
        test_pid,
        {:github, conn.request_path, Plug.Conn.get_req_header(conn, "authorization")}
      )

      Req.Test.json(
        conn,
        Map.put(hex_advisory(), "html_url", "https://github.com/advisories/GHSA-2cfg-hjmp-qrvw")
      )
    end)

    link = link!(case_record, poc, "GHSA-2cfg-hjmp-qrvw")

    assert_received {:github, "/advisories/GHSA-2cfg-hjmp-qrvw", ["Bearer ghs_erlef_cna"]}
    assert {link.owner, link.repo} == {nil, nil}
    assert to_string(link.html_url) == "https://github.com/advisories/GHSA-2cfg-hjmp-qrvw"

    assert %GitHubAdvisoryLink{} = Cases.refresh_github_advisory_link!(link, actor: poc)
    assert_received {:github, "/advisories/GHSA-2cfg-hjmp-qrvw", ["Bearer ghs_erlef_cna"]}
  end

  test "an address GitHub does not answer links nothing", %{poc: poc, case: case_record} do
    GitHubApi.stub(&Plug.Conn.send_resp(&1, 404, "{}"))

    assert {:error, %Invalid{errors: [%{field: :advisory_url}]}} = link(case_record, poc)
    assert references(case_record, poc) == []
  end

  test "an address that is no advisory links nothing", %{poc: poc, case: case_record} do
    stub_github_unreachable()

    assert {:error, %Invalid{errors: [%{field: :advisory_url, message: message}]}} =
             link(case_record, poc, "https://example.com/advisories/GHSA-2cfg-hjmp-qrvw")

    assert message == "is not a GitHub advisory URL or GHSA id"
  end

  test "refresh reads the advisory again and stores what GitHub now says", %{
    poc: poc,
    case: case_record
  } do
    link = link!(case_record, poc)

    GitHubApi.stub(fn conn ->
      assert conn.request_path == "/repos/acme/acme_lib/security-advisories/GHSA-2cfg-hjmp-qrvw"

      Req.Test.json(
        conn,
        hex_advisory()
        |> Map.put("state", "published")
        |> Map.put("cve_id", "CVE-2026-1234")
        |> Map.put("summary", "Header injection in acme_lib (published)")
      )
    end)

    refreshed = Cases.refresh_github_advisory_link!(link, actor: poc)

    assert refreshed.state == :published
    assert refreshed.cve_id == "CVE-2026-1234"
    assert refreshed.title == "Header injection in acme_lib (published)"
    assert refreshed.advisory["state"] == "published"
  end

  test "unlink removes the link and with it the derived reference", %{poc: poc, case: case_record} do
    link = link!(case_record, poc)

    assert :ok = Cases.unlink_github_advisory(link, actor: poc)

    assert Cases.get_case!(case_record.id, actor: poc, load: [:github_advisory_link]).github_advisory_link ==
             nil

    refute Enum.any?(derived_references(case_record, poc), &(&1.url == @hex_url))
  end

  describe "pull" do
    setup %{poc: poc, case: case_record} do
      Fixtures.seed_weakness(113, "Improper Neutralization of CRLF Sequences in HTTP Headers")
      alice = Fixtures.register_user("alice")

      %{link: link!(case_record, poc), alice: alice}
    end

    defp reload(case_record, actor) do
      Cases.get_case!(case_record.id,
        actor: actor,
        load: [:weaknesses, :credits, affected_packages: [:channels]]
      )
    end

    test "a scalar replaces the case's value", %{poc: poc, case: case_record, link: link} do
      Cases.edit_case!(case_record, %{title: "Working title"}, actor: poc)

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:title], actor: poc)
      assert reload(case_record, poc).title == "Header injection in acme_lib"
    end

    test "a description section replaces its field and leaves the others", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      description =
        "### Summary\r\n\r\nacme_lib passes user input into response headers.\r\n\r\n" <>
          "This issue affects acme_lib: before 1.2.3.\r\n\r\n### Details\r\n\r\nNot escaped."

      GitHubApi.stub_advisory(Map.put(hex_advisory(), "description", description))
      link = Cases.refresh_github_advisory_link!(link, actor: poc)

      Cases.edit_case!(
        case_record,
        %{description_md: "Working summary.", workarounds_md: "Strip CRLF."},
        actor: poc
      )

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:description, :details], actor: poc)

      reloaded = reload(case_record, poc)
      assert reloaded.description_md == "acme_lib passes user input into response headers."
      assert reloaded.technical_analysis_md == "Not escaped."
      assert reloaded.workarounds_md == "Strip CRLF."
    end

    test "impact and references cannot be pulled", %{poc: poc, link: link} do
      assert {:error, %Invalid{}} =
               Cases.pull_github_advisory(link, [:impact], actor: poc)

      assert {:error, %Invalid{}} =
               Cases.pull_github_advisory(link, [:references], actor: poc)
    end

    test "the scalars arrive together", %{poc: poc, case: case_record, link: link} do
      GitHubApi.stub_advisory(put_in(hex_advisory(), ["cvss_severities", "cvss_v4", "vector_string"], @vector))

      link = Cases.refresh_github_advisory_link!(link, actor: poc)
      Cases.edit_case!(case_record, %{title: "Working title"}, actor: poc)

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:title, :cvss_v4], actor: poc)

      reloaded = reload(case_record, poc)
      assert reloaded.title == "Header injection in acme_lib"

      assert [%{scenario: "GENERAL", cvss_v4: %{vector: @vector}}] =
               Ash.load!(reloaded, [:metrics], actor: poc).metrics
    end

    test "the CVSS vector replaces the GENERAL score and keeps other scenarios", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      GitHubApi.stub_advisory(put_in(hex_advisory(), ["cvss_severities", "cvss_v4", "vector_string"], @vector))

      link = Cases.refresh_github_advisory_link!(link, actor: poc)
      old = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N"
      general = Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: old}, actor: poc)

      scenario =
        Cases.add_case_metric!(
          %{case_id: case_record.id, scenario: "Local attacker", cvss_v4: old},
          actor: poc
        )

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:cvss_v4], actor: poc)

      assert [
               %{id: general_id, cvss_v4: %{vector: @vector}},
               %{id: scenario_id, cvss_v4: %{vector: ^old}}
             ] =
               Ash.load!(reload(case_record, poc), [:metrics], actor: poc).metrics

      assert {general_id, scenario_id} == {general.id, scenario.id}
    end

    test "CWEs become the advisory's set, credits gain what the case lacks and lose nothing", %{
      poc: poc,
      case: case_record,
      link: link,
      alice: alice
    } do
      Fixtures.seed_weakness(79, "Cross-site Scripting")
      Cases.add_case_weakness!(%{case_id: case_record.id, cwe_id: 79}, actor: poc)

      Cases.add_case_credit!(%{case_id: case_record.id, name: "Bob", credit_types: [:reporter]},
        actor: poc
      )

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:weaknesses, :credits], actor: poc)

      reloaded = reload(case_record, poc)

      assert Enum.map(reloaded.weaknesses, & &1.cwe_id) == [113]

      assert Enum.map(reloaded.credits, &{&1.name, &1.credit_types, &1.user_id}) == [
               {"alice name", [:finder], alice.id},
               {"Bob", [:reporter], nil}
             ]

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:weaknesses, :credits], actor: poc)
      assert length(reload(case_record, poc).credits) == 2
    end

    test "a pull adds a missing role to the person's existing credit", %{
      poc: poc,
      case: case_record,
      link: link,
      alice: alice
    } do
      Cases.add_case_credit!(
        %{case_id: case_record.id, user_id: alice.id, credit_types: [:analyst]},
        actor: poc
      )

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:credits], actor: poc)

      assert [%{user_id: user_id, credit_types: [:finder, :analyst]}] =
               reload(case_record, poc).credits

      assert user_id == alice.id
    end

    test "a credited person without an account here is named from their GitHub profile", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      advisory =
        Map.put(hex_advisory(), "credits_detailed", [
          %{"state" => "accepted", "type" => "finder", "user" => %{"login" => "carol"}}
        ])

      GitHubApi.stub_advisory(advisory, %{"carol" => "Carol Example"})
      link = Cases.refresh_github_advisory_link!(link, actor: poc)

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:credits], actor: poc)

      assert [%{name: "Carol Example", credit_types: [:finder], user_id: nil}] =
               reload(case_record, poc).credits
    end

    test "affected packages arrive with their channels and no boundaries, once", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      assert {:ok, _link} = Cases.pull_github_advisory(link, [:affected], actor: poc)

      assert [%{vendor: "acme", product: "acme_lib", channels: channels}] =
               reload(case_record, poc).affected_packages

      assert channels |> Enum.map(&{&1.purl_type, &1.name}) |> Enum.sort() ==
               [{"github", "acme_lib"}, {"hex", "acme_lib"}]

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:affected], actor: poc)
      assert length(reload(case_record, poc).affected_packages) == 1
      assert Cases.list_version_events!(actor: poc) == []
    end

    test "a frozen case takes nothing", %{poc: poc, case: case_record, link: link} do
      supporter = Fixtures.register_user("pull_frozen_supporter", :supporter)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      Cases.edit_case!(case_record, %{title: "Working title"}, actor: poc)
      approve!(Cases.get_case!(case_record.id, actor: poc), poc)

      assert {:error, %Forbidden{}} =
               Cases.pull_github_advisory(link, [:title], actor: supporter)

      assert reload(case_record, poc).title == "Working title"

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:title], actor: poc)
      assert reload(case_record, poc).title == "Header injection in acme_lib"
    end

    test "an assigned supporter pulls", %{poc: poc, case: case_record, link: link} do
      supporter = Fixtures.register_user("pull_supporter", :supporter)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      Cases.edit_case!(case_record, %{title: "Working title"}, actor: poc)

      assert {:ok, _link} = Cases.pull_github_advisory(link, [:title], actor: supporter)
      assert reload(case_record, poc).title == "Header injection in acme_lib"
    end

    test "nobody else pulls", %{poc: poc, case: case_record, link: link} do
      collaborator = Fixtures.register_user("pull_collaborator")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: collaborator.id}, actor: poc)
      stranger = Fixtures.register_user("pull_stranger", :supporter)

      assert {:error, %Forbidden{}} = Cases.pull_github_advisory(link, [:title], actor: nil)

      assert {:error, %Forbidden{}} =
               Cases.pull_github_advisory(link, [:title], actor: collaborator)

      assert {:error, %Forbidden{}} = Cases.pull_github_advisory(link, [:title], actor: stranger)
    end

    test "an unknown field or none is refused", %{poc: poc, link: link} do
      assert {:error, %Invalid{errors: [%{field: :fields}]}} =
               Cases.pull_github_advisory(link, [:description_md], actor: poc)

      assert {:error, %Invalid{errors: [%{field: :fields}]}} =
               Cases.pull_github_advisory(link, [], actor: poc)
    end
  end

  describe "push" do
    setup %{poc: poc, case: case_record} do
      Fixtures.seed_weakness(113, "Improper Neutralization of CRLF Sequences in HTTP Headers")
      Cases.add_case_weakness!(%{case_id: case_record.id, cwe_id: 113}, actor: poc)
      Cases.edit_case!(case_record, %{title: "Header injection in acme_lib, revised"}, actor: poc)

      %{link: link!(case_record, poc)}
    end

    defp stub_update(answer) do
      test_pid = self()

      GitHubApi.stub(fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)

        send(
          test_pid,
          {:github, conn.method, conn.request_path, Plug.Conn.get_req_header(conn, "authorization"), JSON.decode!(body)}
        )

        Req.Test.json(conn, answer)
      end)
    end

    defp stub_refusal(status, body) do
      GitHubApi.stub(fn conn -> conn |> Plug.Conn.put_status(status) |> Req.Test.json(body) end)
    end

    test "writes the chosen fields as the caller and stores what GitHub answered", %{
      poc: poc,
      link: link
    } do
      stub_update(Map.put(hex_advisory(), "summary", "Header injection in acme_lib, revised"))

      assert {:ok, pushed} = Cases.push_github_advisory(link, [:title, :weaknesses], actor: poc)

      assert_received {:github, "PATCH", "/repos/acme/acme_lib/security-advisories/GHSA-2cfg-hjmp-qrvw",
                       ["Bearer gho_token"], body}

      assert body == %{
               "summary" => "Header injection in acme_lib, revised",
               "cwe_ids" => ["CWE-113"]
             }

      assert pushed.title == "Header injection in acme_lib, revised"
      assert pushed.__metadata__.skipped_credits == []
    end

    test "credits keep the advisory's, add those with a GitHub account, and name the rest", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      bob = Fixtures.register_user("bob")

      Cases.add_case_credit!(
        %{case_id: case_record.id, name: "Bob", credit_types: [:analyst], user_id: bob.id},
        actor: poc
      )

      Cases.add_case_credit!(
        %{case_id: case_record.id, name: "Nobody Here", credit_types: [:reporter]},
        actor: poc
      )

      stub_update(hex_advisory())

      assert {:ok, pushed} = Cases.push_github_advisory(link, [:credits], actor: poc)

      assert_received {:github, "PATCH", _path, _auth, %{"credits" => credits}}

      assert credits == [
               %{"login" => "alice", "type" => "finder"},
               %{"login" => "bob", "type" => "analyst"}
             ]

      assert pushed.__metadata__.skipped_credits == ["Nobody Here"]
    end

    test "affected packages travel as the derived ranges of each channel", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      hex =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            purl_type: "hex",
            name: "acme_lib"
          },
          actor: poc
        )

      Ash.Seed.update!(
        package,
        %{
          derivation_cache: %{
            "channels" => %{
              hex.id => %{
                "github_ranges" => [
                  %{"vulnerable_version_range" => "< 1.2.3", "patched_versions" => ["1.2.3"]}
                ]
              }
            }
          }
        }
      )

      stub_update(hex_advisory())

      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:affected], actor: poc)

      assert_received {:github, "PATCH", _path, _auth, %{"vulnerabilities" => vulnerabilities}}

      assert vulnerabilities == [
               %{
                 "package" => %{"ecosystem" => "erlang", "name" => "acme_lib"},
                 "vulnerable_version_range" => "< 1.2.3",
                 "patched_versions" => "1.2.3"
               }
             ]
    end

    test "pushing affected packages keeps the advisory's entries the case does not derive", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      not_derived = %{
        "package" => %{"ecosystem" => "erlang", "name" => "acme_extra"},
        "vulnerable_version_range" => "< 0.3.0",
        "patched_versions" => "0.3.0",
        "vulnerable_functions" => []
      }

      no_channel = %{
        "package" => %{"ecosystem" => "other", "name" => "acme_widget"},
        "vulnerable_version_range" => "< 2.0.0",
        "patched_versions" => "2.0.0",
        "vulnerable_functions" => []
      }

      advisory =
        Map.update!(hex_advisory(), "vulnerabilities", &(&1 ++ [not_derived, no_channel]))

      GitHubApi.stub_advisory(advisory)
      link = Cases.refresh_github_advisory_link!(link, actor: poc)

      package = Fixtures.add_affected_package(poc, case_record)

      [hex, extra] =
        for name <- ["acme_lib", "acme_extra"] do
          Cases.add_package_channel!(
            %{
              case_id: case_record.id,
              affected_package_id: package.id,
              purl_type: "hex",
              name: name
            },
            actor: poc
          )
        end

      Ash.Seed.update!(
        package,
        %{
          derivation_cache: %{
            "channels" => %{
              hex.id => %{
                "github_ranges" => [
                  %{"vulnerable_version_range" => "< 1.2.3", "patched_versions" => ["1.2.3"]}
                ]
              },
              extra.id => %{"github_ranges" => []}
            }
          }
        }
      )

      stub_update(advisory)

      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:affected], actor: poc)

      assert_received {:github, "PATCH", _path, _auth, %{"vulnerabilities" => vulnerabilities}}

      assert vulnerabilities == [
               %{
                 "package" => %{"ecosystem" => "erlang", "name" => "acme_lib"},
                 "vulnerable_version_range" => "< 1.2.3",
                 "patched_versions" => "1.2.3"
               },
               not_derived,
               no_channel
             ]
    end

    test "stays open on an approved case", %{poc: poc, case: case_record, link: link} do
      approve!(Cases.get_case!(case_record.id, actor: poc), poc)
      stub_update(hex_advisory())

      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:title], actor: poc)
      assert_received {:github, "PATCH", _path, _auth, %{"summary" => _title}}
    end

    test "a refusal from GitHub changes nothing here", %{poc: poc, link: link} do
      stub_refusal(403, %{"message" => "Resource not accessible by integration"})

      assert {:error, %Invalid{errors: [%{field: :fields, message: message}]}} =
               Cases.push_github_advisory(link, [:title], actor: poc)

      # A POC's request falls back to the installation token, so the App is
      # the credential GitHub refused last.
      assert message ==
               "was refused: the EEF CNA app does not have permission to update the advisory on " <>
                 "acme/acme_lib (GitHub: Resource not accessible by integration)"

      assert Ash.reload!(link, authorize?: false).title == "Header injection in acme_lib"
    end

    test "a used-up rate limit is told apart from a missing permission", %{poc: poc, link: link} do
      GitHubApi.stub(fn conn ->
        conn
        |> Plug.Conn.put_resp_header("x-ratelimit-remaining", "0")
        |> Plug.Conn.put_status(403)
        |> Req.Test.json(%{"message" => "API rate limit exceeded for installation."})
      end)

      assert {:error, %Invalid{errors: [%{field: :fields, message: message}]}} =
               Cases.push_github_advisory(link, [:title], actor: poc)

      assert message ==
               "was refused: the GitHub rate limit of the EEF CNA app is used up. Try again later"
    end

    test "a GitHub that has an error is stated as such", %{poc: poc, link: link} do
      stub_refusal(502, %{"message" => "Server Error"})

      assert {:error, %Invalid{errors: [%{field: :fields, message: message}]}} =
               Cases.push_github_advisory(link, [:title], actor: poc)

      assert message == "failed: GitHub had an error (HTTP 502). Try again later"
    end

    test "an advisory GitHub no longer shows the caller is refused", %{poc: poc, link: link} do
      stub_refusal(404, %{"message" => "Not Found"})

      assert {:error, %Invalid{errors: [%{field: :fields, message: message}]}} =
               Cases.push_github_advisory(link, [:title], actor: poc)

      assert message ==
               "was refused: GitHub shows no such advisory. It does not exist, or the credential used cannot see it"
    end

    test "a POC without a GitHub account pushes as the App", %{link: link} do
      hex_poc = Fixtures.sign_in_with_hex("push_hex", "push_hex")
      hex_poc = Ash.update!(hex_poc, %{role: :poc}, action: :set_role, authorize?: false)
      stub_update(hex_advisory())

      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:title], actor: hex_poc)
      assert_received {:github, "PATCH", _path, ["Bearer ghs_acme_lib"], _body}
    end

    test "a global database entry is not pushed", %{poc: poc} do
      other = Fixtures.open_case(poc, %{title: "Global case"})

      hex_advisory()
      |> Map.put("ghsa_id", "GHSA-pwvh-c689-f8q5")
      |> Map.put("html_url", "https://github.com/advisories/GHSA-pwvh-c689-f8q5")
      |> GitHubApi.stub_advisory()

      link = link!(other, poc, "GHSA-pwvh-c689-f8q5")
      stub_github_unreachable()

      assert {:error, %Invalid{errors: [%{field: :fields, message: message}]}} =
               Cases.push_github_advisory(link, [:title], actor: poc)

      assert message == "cannot be pushed: the advisory is a global database entry"
    end

    test "an assigned supporter pushes", %{poc: poc, case: case_record, link: link} do
      supporter = Fixtures.register_user("push_supporter", :supporter)
      GitHubApp.seed_user_installations(supporter, [7])
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      stub_update(hex_advisory())

      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:title], actor: supporter)
      assert_received {:github, "PATCH", _path, ["Bearer gho_token"], _body}
    end

    test "an assigned user without a role pushes as themselves", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      maintainer = Fixtures.register_user("push_maintainer")
      GitHubApp.seed_user_installations(maintainer, [7])
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: maintainer.id}, actor: poc)
      stub_update(hex_advisory())

      assert Cases.can_push_github_advisory?(maintainer, link, [:title], %{}, validate?: true)
      assert {:ok, _pushed} = Cases.push_github_advisory(link, [:title], actor: maintainer)
      assert_received {:github, "PATCH", _path, ["Bearer gho_token"], _body}
    end

    test "an installation on all of the owner's repositories reaches each of them", %{poc: poc} do
      url = "https://github.com/erlef-cna/varsel/security/advisories/GHSA-4f5x-wq2c-hr9m"

      GitHubApi.stub_advisory(%{
        hex_advisory()
        | "html_url" => url,
          "ghsa_id" => "GHSA-4f5x-wq2c-hr9m"
      })

      case_record = Fixtures.open_case(poc, %{title: "Header injection in varsel"})
      link = link!(case_record, poc, url)

      inside = Fixtures.register_user("push_inside")
      outside = Fixtures.register_user("push_outside")
      GitHubApp.seed_user_installations(inside, [1])
      GitHubApp.seed_user_installations(outside, [7])

      for user <- [inside, outside] do
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)
      end

      assert Cases.can_push_github_advisory?(inside, link, [:title], %{}, validate?: true)
      refute Cases.can_push_github_advisory?(outside, link, [:title], %{}, validate?: true)
    end

    test "nobody else pushes, and is refused before GitHub is asked", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      nobody = Fixtures.register_user("push_nobody")
      stranger = Fixtures.register_user("push_stranger", :supporter)

      unreached = Fixtures.register_user("push_unreached")
      elsewhere = Fixtures.register_user("push_elsewhere")
      GitHubApp.seed_user_installations(elsewhere, [1])

      for user <- [unreached, elsewhere] do
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)
      end

      subscriber = Fixtures.register_user("push_subscriber")
      list = Predisclosure.create_predisclosure_list!("Distributors", actor: poc)
      Predisclosure.subscribe_to_predisclosure_list!(list.id, subscriber.id, actor: poc)
      Cases.set_case_predisclosure_lists!(case_record, [list.id], actor: poc)

      for user <- [nobody, stranger, subscriber], do: GitHubApp.seed_user_installations(user, [7])
      stub_github_unreachable()

      for actor <- [nil, nobody, stranger, subscriber, unreached, elsewhere] do
        assert {:error, %Forbidden{}} = Cases.push_github_advisory(link, [:title], actor: actor)
      end

      for actor <- [nobody, stranger, subscriber, unreached, elsewhere] do
        refute Cases.can_push_github_advisory?(actor, link, [:title], %{}, validate?: true)
      end
    end
  end

  describe "add collaborator" do
    setup %{poc: poc, case: case_record} do
      link = link!(case_record, poc)
      alice = Fixtures.register_user("collab-alice#{System.unique_integer([:positive])}")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: alice.id}, actor: poc)

      %{link: link, alice: Ash.load!(alice, :github_username, authorize?: false)}
    end

    defp stub_collaborators(listed) do
      test_pid = self()

      advisory =
        Map.put(hex_advisory(), "collaborating_users", Enum.map(listed, &%{"login" => &1}))

      GitHubApi.stub(fn conn ->
        {:ok, body, conn} = Plug.Conn.read_body(conn)
        auth = Plug.Conn.get_req_header(conn, "authorization")

        case conn.method do
          "GET" ->
            send(test_pid, {:github, "GET", auth})
            Req.Test.json(conn, advisory)

          "PATCH" ->
            %{"collaborating_users" => logins} = sent = JSON.decode!(body)
            send(test_pid, {:github, "PATCH", auth, sent})

            Req.Test.json(
              conn,
              Map.put(advisory, "collaborating_users", Enum.map(logins, &%{"login" => &1}))
            )
        end
      end)
    end

    test "writes the list GitHub reads right before, with the assignee added, as the caller", %{
      poc: poc,
      link: link,
      alice: alice
    } do
      stub_collaborators(["Existing"])

      assert {:ok, added} = Cases.add_github_advisory_collaborator(link, alice.id, actor: poc)

      assert_received {:github, "GET", ["Bearer gho_token"]}
      assert_received {:github, "PATCH", ["Bearer gho_token"], body}
      assert body == %{"collaborating_users" => ["Existing", alice.github_username]}

      assert [%{"login" => "Existing"}, %{"login" => login}] =
               added.advisory["collaborating_users"]

      assert login == alice.github_username
    end

    test "a login GitHub lists already is not written again", %{
      poc: poc,
      link: link,
      alice: alice
    } do
      stub_collaborators([String.upcase(alice.github_username)])

      assert {:ok, _link} = Cases.add_github_advisory_collaborator(link, alice.id, actor: poc)

      assert_received {:github, "GET", _auth}
      refute_received {:github, "PATCH", _auth, _body}
    end

    test "a POC without a GitHub account adds as the App", %{link: link, alice: alice} do
      hex_poc = Fixtures.sign_in_with_hex("collab_hex", "collab_hex")
      hex_poc = Ash.update!(hex_poc, %{role: :poc}, action: :set_role, authorize?: false)
      stub_collaborators([])

      assert {:ok, _link} = Cases.add_github_advisory_collaborator(link, alice.id, actor: hex_poc)
      assert_received {:github, "PATCH", ["Bearer ghs_acme_lib"], _body}
    end

    test "only a person assigned to the case with a GitHub account is added", %{
      poc: poc,
      case: case_record,
      link: link
    } do
      off_case = Fixtures.register_user("collab_off_case")
      hex_user = Fixtures.sign_in_with_hex("collab_hex_only", "collab_hex_only")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: hex_user.id}, actor: poc)
      stub_github_unreachable()

      for user <- [off_case, hex_user] do
        assert {:error, %Invalid{errors: [%{field: :user_id, message: message}]}} =
                 Cases.add_github_advisory_collaborator(link, user.id, actor: poc)

        assert message == "is not assigned to the case with a GitHub account linked"
      end
    end

    test "a refusal from GitHub is stated and changes nothing here", %{
      poc: poc,
      link: link,
      alice: alice
    } do
      GitHubApi.stub(fn
        %{method: "GET"} = conn ->
          Req.Test.json(conn, hex_advisory())

        conn ->
          conn
          |> Plug.Conn.put_status(422)
          |> Req.Test.json(%{
            "message" => "User 'gone' not found, collaborating_users cannot be modified"
          })
      end)

      assert {:error, %Invalid{errors: [%{field: :user_id, message: message}]}} =
               Cases.add_github_advisory_collaborator(link, alice.id, actor: poc)

      assert message ==
               "was refused by GitHub: User 'gone' not found, collaborating_users cannot be modified"

      assert Ash.reload!(link, authorize?: false).advisory == link.advisory
    end

    test "a credential without the permission is told so", %{poc: poc, link: link, alice: alice} do
      GitHubApi.stub(fn
        %{method: "GET"} = conn ->
          Req.Test.json(conn, hex_advisory())

        conn ->
          conn
          |> Plug.Conn.put_status(403)
          |> Req.Test.json(%{"message" => "Resource not accessible by integration"})
      end)

      assert {:error, %Invalid{errors: [%{field: :user_id, message: message}]}} =
               Cases.add_github_advisory_collaborator(link, alice.id, actor: poc)

      # GitHub refused the POC's own token first. The message names the
      # credential of the last refusal.
      assert message ==
               "was refused: the EEF CNA app does not have permission to add #{alice.github_username} " <>
                 "as a collaborator on acme/acme_lib (GitHub: Resource not accessible by integration)"

      assert Ash.reload!(link, authorize?: false).advisory == link.advisory
    end

    test "only a POC adds, and anyone else is refused before GitHub is asked", %{
      poc: poc,
      case: case_record,
      link: link,
      alice: alice
    } do
      supporter = Fixtures.register_user("collab_supporter", :supporter)
      GitHubApp.seed_user_installations(supporter, [7])
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      stub_github_unreachable()

      for actor <- [nil, supporter, alice] do
        assert {:error, %Forbidden{}} =
                 Cases.add_github_advisory_collaborator(link, alice.id, actor: actor)

        refute Cases.can_add_github_advisory_collaborator?(actor, link, alice.id, %{}, validate?: true)
      end

      assert Cases.can_add_github_advisory_collaborator?(poc, link, alice.id, %{}, validate?: true)
    end
  end

  test "the diff sets the case against the stored advisory", %{poc: poc, case: case_record} do
    link = link!(case_record, poc)

    rows = Ash.load!(link, :diff, actor: poc).diff

    assert %{field: :title, status: :same} = Enum.find(rows, &(&1.field == :title))

    assert %{field: :affected, package: "erlang/acme_lib", status: :theirs_only} =
             Enum.find(rows, &(&1.field == :affected))
  end

  test "recording an advisory is reserved to the case's own actions", %{
    poc: poc,
    case: case_record
  } do
    assert {:error, %Forbidden{}} =
             Cases.record_github_advisory_link(
               %{case_id: case_record.id, advisory: hex_advisory()},
               actor: poc
             )
  end

  describe "who may" do
    setup %{poc: poc, case: case_record} do
      supporter = Fixtures.register_user("link_supporter", :supporter)
      collaborator = Fixtures.register_user("link_collaborator")

      for user <- [supporter, collaborator] do
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)
        GitHubApp.seed_user_installations(user, [7])
      end

      %{supporter: supporter, collaborator: collaborator}
    end

    test "nobody signed in is refused before GitHub is asked", %{poc: poc, case: case_record} do
      stub_github_unreachable()

      assert {:error, %Forbidden{}} = link(case_record, nil)
      assert {:error, %Forbidden{}} = Ash.read(GitHubAdvisoryLink, actor: nil)

      GitHubApi.stub_advisory(hex_advisory())
      link = link!(case_record, poc)
      stub_github_unreachable()

      assert {:error, %Forbidden{}} = Cases.refresh_github_advisory_link(link, actor: nil)
      assert {:error, %Forbidden{}} = Cases.unlink_github_advisory(link, actor: nil)
    end

    test "a signed-in person without a role or an assignment is refused before GitHub is asked",
         %{poc: poc, case: case_record} do
      stub_github_unreachable()
      stranger = Fixtures.register_user("link_nobody")

      assert {:error, %Forbidden{}} = link(case_record, stranger)
      assert Ash.read!(GitHubAdvisoryLink, actor: stranger) == []

      GitHubApi.stub_advisory(hex_advisory())
      link = link!(case_record, poc)
      stub_github_unreachable()

      assert {:error, %Forbidden{}} = Cases.refresh_github_advisory_link(link, actor: stranger)
      assert {:error, %Forbidden{}} = Cases.unlink_github_advisory(link, actor: stranger)
    end

    test "a link naming no case is refused before GitHub is asked", %{poc: poc} do
      stub_github_unreachable()

      for actor <- [nil, poc] do
        assert {:error, %Invalid{errors: [%Ash.Error.Changes.Required{field: :case_id}]}} =
                 Cases.link_github_advisory(%{advisory_url: @hex_url}, actor: actor)
      end
    end

    test "an assigned supporter links, refreshes and unlinks", %{
      case: case_record,
      supporter: supporter
    } do
      link = link!(case_record, supporter)
      assert %GitHubAdvisoryLink{} = Cases.refresh_github_advisory_link!(link, actor: supporter)
      assert :ok = Cases.unlink_github_advisory(link, actor: supporter)
    end

    test "an assigned collaborator without a role reads and refreshes, and neither links nor unlinks",
         %{
           poc: poc,
           case: case_record,
           collaborator: collaborator
         } do
      stub_github_unreachable()
      assert {:error, %Forbidden{}} = link(case_record, collaborator)

      GitHubApi.stub_advisory(hex_advisory())
      link = link!(case_record, poc)

      assert %GitHubAdvisoryLink{} =
               Cases.refresh_github_advisory_link!(link, actor: collaborator)

      assert {:error, %Forbidden{}} = Cases.unlink_github_advisory(link, actor: collaborator)

      assert Cases.get_case!(case_record.id, actor: collaborator, load: [:github_advisory_link]).github_advisory_link.id ==
               link.id
    end

    test "a supporter off the case sees and does nothing", %{poc: poc, case: case_record} do
      GitHubApi.stub_advisory(hex_advisory())
      stranger = Fixtures.register_user("link_stranger", :supporter)
      GitHubApp.seed_user_installations(stranger, [7])

      assert {:error, %Forbidden{}} = link(case_record, stranger)
      assert Ash.read!(GitHubAdvisoryLink, authorize?: false) == []

      link = link!(case_record, poc)

      assert {:error, %Forbidden{}} = Cases.refresh_github_advisory_link(link, actor: stranger)
      assert {:error, %Forbidden{}} = Cases.unlink_github_advisory(link, actor: stranger)
      assert Ash.read!(GitHubAdvisoryLink, actor: stranger) == []
    end

    test "an approved case keeps its link as it is, and still refreshes", %{
      poc: poc,
      case: case_record,
      supporter: supporter
    } do
      link = link!(case_record, poc)
      approve!(case_record, poc)

      assert {:error, %Forbidden{}} = Cases.unlink_github_advisory(link, actor: supporter)
      assert %GitHubAdvisoryLink{} = Cases.refresh_github_advisory_link!(link, actor: poc)
      assert %GitHubAdvisoryLink{} = Cases.refresh_github_advisory_link!(link, actor: supporter)
      assert :ok = Cases.unlink_github_advisory(link, actor: poc)
    end

    test "an approved case takes a link from a POC only", %{poc: poc, supporter: supporter} do
      other = Fixtures.open_case(poc, %{title: "Approved case"})
      Cases.assign_case_user!(%{case_id: other.id, user_id: supporter.id}, actor: poc)
      approve!(other, poc)
      GitHubApi.stub_advisory(hex_advisory())

      assert {:error, %Forbidden{}} = link(other, supporter)
      assert Ash.read!(GitHubAdvisoryLink, authorize?: false) == []

      assert {:ok, %GitHubAdvisoryLink{}} = link(other, poc)
    end
  end
end
