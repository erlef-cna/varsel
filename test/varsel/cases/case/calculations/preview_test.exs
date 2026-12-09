# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Calculations.PreviewTest do
  @moduledoc """
  Golden test: a case modelled after the published CVE-2025-4754 record
  (ash_authentication_phoenix) must render the same structured CNA data —
  affected entries, cpeApplicability, problemTypes, impacts, credits, metrics
  and reference order. Prose (descriptions) is authored per case, so only its
  markdown round-trip is asserted, not byte parity with the old record.
  """

  use Varsel.DataCase, async: false

  alias Ash.Error.Query.NotFound
  alias Varsel.Cases
  alias Varsel.Cases.Case.Calculations.Preview.Result
  alias Varsel.Fixtures
  alias Varsel.Test.GitHubAdvisoryFixtures
  alias Varsel.Test.GitHubApi
  alias Varsel.Test.GitHubApp
  alias Varsel.Test.StubGitBackend

  @repo "https://github.com/team-alembic/ash_authentication_phoenix"
  @intro_sha "1111111111111111111111111111111111111111"
  @fix_sha "a3253fb4fc7145aeb403537af1c24d3a8d51ffb1"
  @cpe "cpe:2.3:a:team-alembic:ash_authentication_phoenix:*:*:*:*:*:*:*:*"
  @vector "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
  @advisory "https://github.com/team-alembic/ash_authentication_phoenix/security/advisories/GHSA-f7gq-h8jv-h3cq"
  @dead_repo "https://github.com/dropbox/esaml"
  @dead_intro_sha "deeb84378d5c82153b470e99d24f77c38afca14a"

  setup do
    poc = Fixtures.register_user("render_poc", :poc)

    Fixtures.seed_weakness(613, "Insufficient Session Expiration")
    Fixtures.seed_attack_pattern(593, "Session Hijacking")

    # The intro predates every release (v1.0.0 is the earliest); fixed in v2.10.0.
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.0.0", "v2.10.0"],
      {@repo, @fix_sha} => ["v2.10.0"]
    })

    Application.put_env(:varsel, :hex_stub_packages, %{
      "ash_authentication_phoenix" => ["1.0.0", "2.9.0", "2.10.0"]
    })

    on_exit(fn -> Application.delete_env(:varsel, :hex_stub_packages) end)

    case_record =
      Fixtures.open_case(poc, %{
        title: "Missing Session Revocation on Logout in ash_authentication_phoenix",
        description_md:
          "Insufficient Session Expiration vulnerability in ash-project " <>
            "ash_authentication_phoenix allows Session Hijacking."
      })

    Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: @vector}, actor: poc)

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "ash-project",
        product: "ash_authentication_phoenix",
        repo_url: @repo,
        cpe: @cpe,
        program_files: [%{path: "lib/ash_authentication_phoenix/controller.ex"}]
      })

    # One hex channel; the github entry renders implicitly from repo_url.
    Cases.add_package_channel!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        purl_type: "hex",
        name: "ash_authentication_phoenix"
      },
      actor: poc
    )

    # Affected since the first release; fixed in 2.10.0.
    Cases.add_version_event!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        event: :introduced,
        commit_sha: @intro_sha
      },
      actor: poc
    )

    Cases.add_version_event!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        event: :fixed,
        commit_sha: @fix_sha
      },
      actor: poc
    )

    Cases.add_case_reference!(
      %{
        case_id: case_record.id,
        url: @advisory,
        tags: ["vendor-advisory", "related"],
        position: 0
      },
      actor: poc
    )

    Cases.add_case_reference!(
      %{
        case_id: case_record.id,
        url: "https://github.com/team-alembic/ash_authentication_phoenix/pull/634",
        tags: ["patch"],
        position: 1
      },
      actor: poc
    )

    Cases.add_case_weakness!(%{case_id: case_record.id, cwe_id: 613}, actor: poc)
    Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 593}, actor: poc)

    for {name, organization, types} <- [
          {"James Harton", nil, [:remediation_reviewer]},
          {"Zach Daniel", nil, [:remediation_developer, :finder]},
          {"Mike Buhot", nil, [:analyst]},
          {"Jonatan Männchen", "EEF", [:analyst]},
          {"josh Price", nil, [:analyst]}
        ] do
      Cases.add_case_credit!(
        %{case_id: case_record.id, name: name, organization: organization, credit_types: types},
        actor: poc
      )
    end

    # The published record's CVE ID, reserved then assigned to the case.
    reserved = Fixtures.reserved_cve_record("CVE-2025-4754")

    case_record =
      Cases.assign_case_cve_id!(case_record, %{cve_record_id: reserved.id}, actor: poc)

    # The :preview calculation reads cached derivations, so refresh them once
    # here (as the UI and the publish path do before rendering/validating).
    {:ok, case_record} = Cases.refresh_case_derivation(case_record, actor: poc)

    %{poc: poc, case: case_record}
  end

  # Refresh cached derivations before rendering (as the UI and publish do);
  # the nested describe setups build their own cases, so refresh per call.
  defp render!(case_record, actor) do
    {:ok, _} = Cases.refresh_case_derivation(case_record, actor: actor)
    Cases.get_case!(case_record.id, load: [:preview], actor: actor).preview
  end

  # The CNA container from a Result, for the per-field assertions below.
  defp cna(%Result{cve_record: cve_record}), do: cve_record["containers"]["cna"]

  defp result_reference(result, url) do
    result |> cna() |> Map.fetch!("references") |> Enum.find(&(&1["url"] == url))
  end

  test "renders dateAssigned from the assignment, and datePublic once set", %{
    poc: poc,
    case: case_record
  } do
    cna = cna(render!(case_record, poc))
    assert {:ok, date_assigned, 0} = DateTime.from_iso8601(cna["dateAssigned"])
    assert DateTime.compare(date_assigned, case_record.cve_assigned_at) == :eq
    refute Map.has_key?(cna, "datePublic")

    case_record =
      Cases.edit_case!(case_record, %{date_public: ~U[2026-01-15 09:30:00Z]}, actor: poc)

    assert cna(render!(case_record, poc))["datePublic"] == "2026-01-15T09:30:00.000Z"
  end

  test "renders timestamps at the millisecond precision CVE Services returns", %{
    poc: poc,
    case: case_record
  } do
    case_record =
      Cases.edit_case!(
        case_record,
        %{
          date_public: ~U[2026-06-02 13:41:37Z],
          timeline: [%{time: ~U[2026-05-01 08:00:00Z], value_md: "Reported."}]
        },
        actor: poc
      )

    cna = cna(render!(case_record, poc))
    assert cna["dateAssigned"] =~ ~r/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/
    assert cna["datePublic"] == "2026-06-02T13:41:37.000Z"
    assert [%{"time" => "2026-05-01T08:00:00.000Z"}] = cna["timeline"]
  end

  test "renders the technical analysis, proof of concept and authored impact prose", %{
    poc: poc,
    case: case_record
  } do
    Cases.edit_case!(
      case_record,
      %{
        technical_analysis_md: "The token is never revoked.",
        proof_of_concept_md: "1. Log out.\n2. Replay the old cookie."
      },
      actor: poc
    )

    [impact] = Cases.list_case_impacts!(query: [filter: [case_id: case_record.id]], actor: poc)

    Cases.edit_case_impact!(impact, %{description_md: "A session **outlives** logout."}, actor: poc)

    cna = cna(render!(case_record, poc))

    assert cna["x_technicalAnalysis"] == [
             %{
               "lang" => "en",
               "value" => "The token is never revoked.",
               "supportingMedia" => [
                 %{
                   "base64" => false,
                   "type" => "text/html",
                   "value" => "<p>The token is never revoked.</p>"
                 },
                 %{
                   "base64" => false,
                   "type" => "text/markdown",
                   "value" => "The token is never revoked."
                 }
               ]
             }
           ]

    assert [%{"lang" => "en", "supportingMedia" => [html, markdown]}] = cna["x_proofOfConcept"]
    assert html["value"] == "<ol>\n<li>Log out.</li>\n<li>Replay the old cookie.</li>\n</ol>"
    assert markdown["value"] == "1. Log out.\n2. Replay the old cookie."

    assert cna["impacts"] == [
             %{
               "capecId" => "CAPEC-593",
               "descriptions" => [
                 %{
                   "lang" => "en",
                   "value" => "A session outlives logout.",
                   "supportingMedia" => [
                     %{
                       "base64" => false,
                       "type" => "text/html",
                       "value" => "<p>A session <strong>outlives</strong> logout.</p>"
                     },
                     %{
                       "base64" => false,
                       "type" => "text/markdown",
                       "value" => "A session **outlives** logout."
                     }
                   ]
                 }
               ]
             }
           ]
  end

  test "renders the affected entries exactly as published", %{poc: poc, case: case_record} do
    result = render!(case_record, poc)

    assert cna(result)["affected"] == [
             %{
               "collectionURL" => "https://repo.hex.pm",
               "cpes" => [@cpe],
               "defaultStatus" => "unaffected",
               "packageName" => "ash_authentication_phoenix",
               "packageURL" => "pkg:hex/ash_authentication_phoenix",
               "product" => "ash_authentication_phoenix",
               "programFiles" => ["lib/ash_authentication_phoenix/controller.ex"],
               "repo" => @repo,
               "vendor" => "ash-project",
               "versions" => [
                 %{
                   "lessThan" => "2.10.0",
                   "status" => "affected",
                   "version" => "1.0.0",
                   "versionType" => "semver"
                 }
               ]
             },
             %{
               "collectionURL" => "https://github.com",
               "cpes" => [@cpe],
               "defaultStatus" => "unaffected",
               "packageName" => "team-alembic/ash_authentication_phoenix",
               "packageURL" => "pkg:github/team-alembic/ash_authentication_phoenix",
               "product" => "ash_authentication_phoenix",
               "programFiles" => ["lib/ash_authentication_phoenix/controller.ex"],
               "repo" => @repo,
               "vendor" => "ash-project",
               "versions" => [
                 %{
                   "lessThan" => @fix_sha,
                   "status" => "affected",
                   "version" => @intro_sha,
                   "versionType" => "git"
                 }
               ]
             }
           ]
  end

  test "renders cpeApplicability with the earliest affected release as the lower bound", %{
    poc: poc,
    case: case_record
  } do
    # The intro predates every release, so the earliest real tag (v1.0.0) is the
    # concrete lower bound of the affected range (there is no since-beginning "0").
    result = render!(case_record, poc)

    assert cna(result)["cpeApplicability"] == [
             %{
               "operator" => "AND",
               "nodes" => [
                 %{
                   "operator" => "OR",
                   "negate" => false,
                   "cpeMatch" => [
                     %{
                       "criteria" => @cpe,
                       "versionStartIncluding" => "1.0.0",
                       "versionEndExcluding" => "2.10.0",
                       "vulnerable" => true
                     }
                   ]
                 }
               ]
             }
           ]
  end

  test "renders classifications, credits and metrics as published", %{poc: poc, case: case_record} do
    result = render!(case_record, poc)

    assert cna(result)["problemTypes"] == [
             %{
               "descriptions" => [
                 %{
                   "cweId" => "CWE-613",
                   "description" => "CWE-613 Insufficient Session Expiration",
                   "lang" => "en",
                   "type" => "CWE"
                 }
               ]
             }
           ]

    assert cna(result)["impacts"] == [
             %{
               "capecId" => "CAPEC-593",
               "descriptions" => [%{"lang" => "en", "value" => "CAPEC-593 Session Hijacking"}]
             }
           ]

    assert cna(result)["credits"] == [
             %{"lang" => "en", "type" => "finder", "value" => "Zach Daniel"},
             %{"lang" => "en", "type" => "analyst", "value" => "Jonatan Männchen / EEF"},
             %{"lang" => "en", "type" => "analyst", "value" => "josh Price"},
             %{"lang" => "en", "type" => "analyst", "value" => "Mike Buhot"},
             %{"lang" => "en", "type" => "remediation developer", "value" => "Zach Daniel"},
             %{"lang" => "en", "type" => "remediation reviewer", "value" => "James Harton"}
           ]

    assert [
             %{
               "format" => "CVSS",
               "scenarios" => [%{"lang" => "en", "value" => "GENERAL"}],
               "cvssV4_0" => cvss
             }
           ] =
             cna(result)["metrics"]

    assert cvss["vectorString"] == @vector
    assert cvss["baseScore"] == 2.3
    assert cvss["baseSeverity"] == "LOW"
    assert cvss["attackVector"] == "NETWORK"
    assert cvss["attackRequirements"] == "PRESENT"
    assert cvss["userInteraction"] == "PASSIVE"
    assert cvss["Automatable"] == "NOT_DEFINED"
    assert cvss["providerUrgency"] == "NOT_DEFINED"
    refute Map.has_key?(cvss, "exploitMaturity")
  end

  test "orders weaknesses by CWE id and impacts by CAPEC id", %{poc: poc, case: case_record} do
    Fixtures.seed_weakness(89, "SQL Injection")
    Fixtures.seed_weakness(502, "Deserialization of Untrusted Data")
    Fixtures.seed_attack_pattern(66, "SQL Injection")

    Cases.add_case_weakness!(%{case_id: case_record.id, cwe_id: 502}, actor: poc)
    Cases.add_case_weakness!(%{case_id: case_record.id, cwe_id: 89}, actor: poc)
    Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 66}, actor: poc)

    cna = cna(render!(case_record, poc))

    assert for(%{"descriptions" => [%{"cweId" => id}]} <- cna["problemTypes"], do: id) ==
             ["CWE-89", "CWE-502", "CWE-613"]

    assert for(%{"capecId" => id} <- cna["impacts"], do: id) == ["CAPEC-66", "CAPEC-593"]
  end

  test "renders the GENERAL metric first, then the scenarios alphabetically", %{
    poc: poc,
    case: case_record
  } do
    rce = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    local = "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"

    # Case-insensitive: byte order would put the capital R first.
    for {scenario, vector} <- [
          {"Remote, built without stack protection", rce},
          {"local attacker", local}
        ] do
      Cases.add_case_metric!(%{case_id: case_record.id, scenario: scenario, cvss_v4: vector},
        actor: poc
      )
    end

    assert [
             %{
               "scenarios" => [%{"lang" => "en", "value" => "GENERAL"}],
               "cvssV4_0" => %{"vectorString" => @vector}
             },
             %{
               "scenarios" => [%{"lang" => "en", "value" => "local attacker"}],
               "cvssV4_0" => %{"vectorString" => ^local}
             },
             %{
               "scenarios" => [
                 %{"lang" => "en", "value" => "Remote, built without stack protection"}
               ],
               "cvssV4_0" => %{"vectorString" => ^rce}
             }
           ] = cna(render!(case_record, poc))["metrics"]

    assert ["GENERAL", "local attacker", "Remote, built without stack protection"] ==
             case_record
             |> Ash.load!([:metrics], actor: poc)
             |> Map.fetch!(:metrics)
             |> Enum.map(& &1.scenario)
  end

  test "orders references: advisory, self-links, stored patches, commits", %{
    poc: poc,
    case: case_record
  } do
    result = render!(case_record, poc)

    assert Enum.map(cna(result)["references"], & &1["url"]) == [
             @advisory,
             "https://cna.erlef.org/cves/CVE-2025-4754.html",
             "https://osv.dev/vulnerability/EEF-CVE-2025-4754",
             "https://github.com/team-alembic/ash_authentication_phoenix/pull/634",
             "#{@repo}/commit/#{@intro_sha}",
             "#{@repo}/commit/#{@fix_sha}"
           ]

    assert List.first(cna(result)["references"])["tags"] == ["vendor-advisory", "related"]
  end

  test "names every derived reference and keeps a stored name", %{poc: poc, case: case_record} do
    Cases.add_case_reference!(
      %{
        case_id: case_record.id,
        url: "https://example.com/writeup",
        name: "A write-up",
        tags: ["technical-description"]
      },
      actor: poc
    )

    result = render!(case_record, poc)
    names = Map.new(cna(result)["references"], &{&1["url"], &1["name"]})

    assert names["https://cna.erlef.org/cves/CVE-2025-4754.html"] ==
             "EEF CNA record for CVE-2025-4754"

    assert names["https://osv.dev/vulnerability/EEF-CVE-2025-4754"] ==
             "OSV record EEF-CVE-2025-4754"

    assert names["#{@repo}/commit/#{@intro_sha}"] ==
             "Introducing commit 1111111 in team-alembic/ash_authentication_phoenix"

    assert names["#{@repo}/commit/#{@fix_sha}"] ==
             "Fix commit a3253fb in team-alembic/ash_authentication_phoenix"

    assert %{"tags" => ["related"]} =
             Enum.find(cna(result)["references"], &(&1["url"] == "#{@repo}/commit/#{@intro_sha}"))

    assert names["https://example.com/writeup"] == "A write-up"
    refute Map.has_key?(Enum.find(cna(result)["references"], &(&1["url"] == @advisory)), "name")
  end

  test "keeps the self reference merely `related` while a vendor advisory is stored", %{
    poc: poc,
    case: case_record
  } do
    result = render!(case_record, poc)

    assert %{"tags" => ["related"]} = self_reference(result)
  end

  test "tags the self reference `third-party-advisory` when no vendor advisory is stored", %{
    poc: poc,
    case: case_record
  } do
    {:ok, references} = Cases.list_case_references(actor: poc)

    references
    |> Enum.filter(&("vendor-advisory" in &1.tags))
    |> Enum.each(&Cases.remove_case_reference!(&1, actor: poc))

    result = render!(case_record, poc)

    assert %{"tags" => ["related", "third-party-advisory"]} = self_reference(result)
  end

  describe "the linked GitHub advisory" do
    @linked "https://github.com/team-alembic/ash_authentication_phoenix/security/advisories/GHSA-2cfg-hjmp-qrvw"

    defp link!(case_record, poc, url) do
      advisory = Map.put(GitHubAdvisoryFixtures.hex_advisory(), "html_url", url)

      GitHubApp.seed_installation(
        %{id: 7, account: "team-alembic", repository_selection: :selected},
        repositories: ["team-alembic/ash_authentication_phoenix"],
        token: "ghs_ash_authentication_phoenix"
      )

      GitHubApp.seed_user_installations(poc, [7])
      GitHubApi.stub(&Req.Test.json(&1, advisory))
      Cases.link_github_advisory!(%{case_id: case_record.id, advisory_url: url}, actor: poc)
    end

    defp drop_stored_advisory(poc) do
      {:ok, references} = Cases.list_case_references(actor: poc)

      references
      |> Enum.filter(&("vendor-advisory" in &1.tags))
      |> Enum.each(&Cases.remove_case_reference!(&1, actor: poc))
    end

    test "leads the references as the vendor advisory without being stored", %{
      poc: poc,
      case: case_record
    } do
      drop_stored_advisory(poc)
      link!(case_record, poc, @linked)

      result = render!(case_record, poc)

      assert [%{"url" => @linked, "tags" => ["vendor-advisory", "related"]} | _rest] =
               cna(result)["references"]

      assert %{"tags" => ["related"]} = self_reference(result)

      refute [actor: poc]
             |> Cases.list_case_references!()
             |> Enum.map(&to_string(&1.url))
             |> Enum.member?(@linked)
    end

    test "a stored reference carrying the same URL wins, once", %{poc: poc, case: case_record} do
      link!(case_record, poc, @advisory)

      result = render!(case_record, poc)
      urls = Enum.map(cna(result)["references"], & &1["url"])

      assert List.first(urls) == @advisory
      assert Enum.count(urls, &(&1 == @advisory)) == 1
    end
  end

  describe "the OTP version-scheme reference" do
    @version_scheme "https://www.erlang.org/doc/system/versions.html#order-of-versions"

    test "is absent from a record naming no OTP versions", %{poc: poc, case: case_record} do
      result = render!(case_record, poc)

      refute Enum.any?(cna(result)["references"], &(&1["url"] == @version_scheme))
    end

    # OTP versions are only partially ordered, so a reader comparing them
    # numerically would get the wrong answer about their own release.
    test "is derived from an OTP-versioned channel", %{poc: poc, case: case_record} do
      otp_repo = "https://github.com/erlang/otp"

      StubGitBackend.stub_tags(%{
        {otp_repo, @intro_sha} => ["OTP-27.0", "OTP-27.3.4.3"],
        {otp_repo, @fix_sha} => ["OTP-27.3.4.3"]
      })

      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "Erlang",
          product: "OTP",
          repo_url: otp_repo
        })

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "software-id",
          namespace: "erlang.org",
          name: "otp",
          version_type: :otp
        },
        actor: poc
      )

      for attrs <- [
            %{event: :introduced, commit_sha: @intro_sha},
            %{event: :fixed, commit_sha: @fix_sha}
          ] do
        Cases.add_version_event!(
          Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
          actor: poc
        )
      end

      result = render!(case_record, poc)

      assert %{"tags" => ["x_version-scheme"]} =
               Enum.find(cna(result)["references"], &(&1["url"] == @version_scheme))
    end
  end

  defp self_reference(result) do
    Enum.find(
      cna(result)["references"],
      &(&1["url"] == "https://cna.erlef.org/cves/CVE-2025-4754.html")
    )
  end

  test "derives prose from markdown with plaintext, HTML and markdown representations", %{
    poc: poc,
    case: case_record
  } do
    result = render!(case_record, poc)

    assert [%{"lang" => "en", "value" => plaintext, "supportingMedia" => [html, markdown]}] =
             cna(result)["descriptions"]

    assert plaintext =~ "Insufficient Session Expiration vulnerability"
    # The affected versions are appended by the renderer, not written by the
    # author — see Varsel.Cases.Description.AffectedSummary.
    assert plaintext =~ "\n\nThis issue affects ash_authentication_phoenix:"

    assert html["type"] == "text/html"
    assert html["base64"] == false
    assert html["value"] =~ "<p>"
    assert html["value"] =~ "<p>This issue affects ash_authentication_phoenix:"

    assert markdown["type"] == "text/markdown"
    assert markdown["base64"] == false
    assert markdown["value"] =~ "This issue affects ash_authentication_phoenix:"
  end

  # Clients read the calculation to see what will ship, so that they know not to
  # write the sentence into `description_md` themselves.
  test "the sentence is loadable on its own", %{poc: poc, case: case_record} do
    case_record = Ash.load!(case_record, :affected_summary, actor: poc)

    assert case_record.affected_summary =~ "This issue affects ash_authentication_phoenix:"
    refute case_record.affected_summary =~ "Insufficient Session Expiration"
  end

  test "the appended sentence names every affected range, once", %{poc: poc, case: case_record} do
    result = render!(case_record, poc)
    [%{"value" => plaintext}] = cna(result)["descriptions"]

    # Exactly one — an author who also typed it would publish it twice, which is
    # what the description docs warn against.
    assert length(String.split(plaintext, "This issue affects")) == 2
  end

  test "assembles the full record and it passes schema validation", %{poc: poc, case: case_record} do
    result = render!(case_record, poc)
    cve_json = result.cve_record

    assert result.blockers == []
    assert cve_json["cveMetadata"]["cveId"] == "CVE-2025-4754"
    assert cve_json["cveMetadata"]["assignerShortName"] == "EEF"
    assert cve_json["dataType"] == "CVE_RECORD"

    assert %{valid: true, errors: []} = Varsel.CVE.validate_cve_record!(cve_json)
  end

  test "escape hatches: versions_override, entry_override, cna_override", %{
    poc: poc,
    case: case_record
  } do
    case_record = Ash.load!(case_record, [affected_packages: [:channels]], authorize?: false)
    [package] = case_record.affected_packages
    hex_channel = Enum.find(package.channels, &(&1.purl_type == "hex"))

    Cases.edit_package_channel!(
      hex_channel,
      %{
        versions_override: [
          %{
            "version" => "1.0.0",
            "lessThan" => "9.9.9",
            "status" => "affected",
            "versionType" => "semver"
          }
        ],
        entry_override: %{"platforms" => ["BEAM"]}
      },
      actor: poc
    )

    Cases.edit_case!(case_record, %{cna_override: %{"tags" => ["exclusively-hosted-service"]}}, actor: poc)

    case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
    result = render!(case_record, poc)

    hex_entry =
      Enum.find(cna(result)["affected"], &(&1["collectionURL"] == "https://repo.hex.pm"))

    assert hex_entry["versions"] == [
             %{
               "version" => "1.0.0",
               "lessThan" => "9.9.9",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    assert hex_entry["platforms"] == ["BEAM"]
    assert cna(result)["tags"] == ["exclusively-hosted-service"]

    assert "ash_authentication_phoenix/hex: versions_override" in result.overrides_applied
    assert "ash_authentication_phoenix/hex: entry_override" in result.overrides_applied
    assert "cna_override" in result.overrides_applied
  end

  test "derives the OSV document from the rendered record, hex.pm versions included", %{
    poc: poc,
    case: case_record
  } do
    result = render!(case_record, poc)

    assert result.osv_status == nil
    assert result.osv_record["id"] == "EEF-CVE-2025-4754"
    assert is_binary(result.osv_record["published"])

    hex_entry = Enum.find(result.osv_record["affected"], &(&1["package"]["ecosystem"] == "Hex"))
    assert hex_entry["package"]["name"] == "ash_authentication_phoenix"
    assert [%{"type" => "SEMVER", "events" => [_ | _]}] = hex_entry["ranges"]
    assert hex_entry["versions"] == ["1.0.0", "2.9.0"]
  end

  test "a cna_override the converter cannot read costs the OSV document, not the preview", %{
    poc: poc,
    case: case_record
  } do
    Cases.edit_case!(case_record, %{cna_override: %{"metrics" => ["not a metric"]}}, actor: poc)
    case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)

    result = render!(case_record, poc)

    assert cna(result)["metrics"] == ["not a metric"]
    assert result.osv_record == nil
    assert result.osv_status =~ "OSV derivation failed"
  end

  test "render blockers are derivation-level only", %{poc: poc} do
    empty_case = Fixtures.open_case(poc, %{title: nil})

    result = render!(empty_case, poc)

    # Missing content surfaces through the validators; blockers stay empty until
    # a package's derivation itself has a problem.
    assert result.blockers == []
  end

  test "a derivation left stale by a later fact blocks publish", %{poc: poc, case: case_record} do
    # The setup already refreshed once. Add another boundary fact afterwards so
    # the cache predates it, then preview WITHOUT refreshing (as the transcript
    # did) — the stale cache must surface as a blocker instead of silently
    # rendering the old ranges.
    [package] = Ash.load!(case_record, [:affected_packages], authorize?: false).affected_packages

    Cases.add_version_event!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        event: :fixed,
        version: "3.0.0"
      },
      actor: poc
    )

    preview = Cases.get_case!(case_record.id, load: [:preview], actor: poc).preview

    assert Enum.any?(preview.blockers, &(&1 =~ "version derivation is out of date"))
  end

  test "a package that derives no versions blocks publish", %{poc: poc} do
    # An affected package with an introduced boundary but no channel and no
    # repo_url: the derivation is fresh but yields nothing renderable.
    case_record = Fixtures.open_case(poc, %{title: "No derivable versions"})

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "acme",
        product: "acme_lib",
        repo_url: nil
      })

    Cases.add_version_event!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        event: :introduced,
        version: "1.0.0"
      },
      actor: poc
    )

    result = render!(case_record, poc)

    assert Enum.any?(result.blockers, &(&1 =~ "derived no affected versions"))
  end

  test "a pending fix blocks publish unless allowed", %{poc: poc, case: case_record} do
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.0.0", "v2.10.0"],
      {@repo, @fix_sha} => []
    })

    result = render!(case_record, poc)
    assert Enum.any?(result.blockers, &(&1 =~ "no containing release"))

    case_record = Ash.load!(case_record, [:affected_packages], authorize?: false)
    [package] = case_record.affected_packages
    Cases.edit_affected_package!(package, %{allow_unreleased_fix: true}, actor: poc)

    case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
    result = render!(case_record, poc)
    refute Enum.any?(result.blockers, &(&1 =~ "no containing release"))
  end

  test "an unreleased intro blocks publish unless allowed", %{poc: poc, case: case_record} do
    # The intro resolves to no tag; the fix still lands in its release.
    StubGitBackend.stub_tags(%{{@repo, @fix_sha} => ["v2.10.0"]})
    StubGitBackend.stub_all_tags(%{@repo => ["v1.0.0"]})

    result = render!(case_record, poc)
    assert Enum.any?(result.blockers, &(&1 =~ "intro #{@intro_sha} has no containing release"))

    case_record = Ash.load!(case_record, [:affected_packages], authorize?: false)
    [package] = case_record.affected_packages
    Cases.edit_affected_package!(package, %{allow_unreleased_intro: true}, actor: poc)

    case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
    result = render!(case_record, poc)
    refute Enum.any?(result.blockers, &(&1 =~ "has no containing release"))
  end

  describe "a repository that no longer answers" do
    setup %{poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "esaml case"})

      # The repository was deleted, so every git question fails.
      StubGitBackend.stub_unreachable(%{
        @dead_repo => {:clone_failed, {:http_error, 401, "Repository not found."}}
      })

      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "dropbox",
          product: "esaml",
          repo_url: @dead_repo
        })

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "hex",
          name: "esaml"
        },
        actor: poc
      )

      # The intro is stated twice: the SHA bounds the git channel, the version
      # names the release for the registry channel.
      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :introduced,
          commit_sha: @dead_intro_sha
        },
        actor: poc
      )

      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :introduced,
          version: "0.1.0"
        },
        actor: poc
      )

      %{dead_case: case_record, dead_package: package}
    end

    defp mark_unreachable(package, poc) do
      Cases.edit_affected_package!(package, %{repo_unreachable: true}, actor: poc)
    end

    defp hex_entry(cna) do
      Enum.find(cna["affected"], &(&1["packageName"] == "esaml" and &1["collectionURL"]))
    end

    test "an unreachable repository blocks publishing until it is declared", %{
      poc: poc,
      dead_case: case_record
    } do
      result = render!(case_record, poc)

      assert Enum.any?(
               result.blockers,
               &(&1 =~
                   "cannot resolve versions: the host asks for credentials (HTTP 401): " <>
                     "the repository is not public, or it does not exist at this URL")
             )
    end

    test "declaring it derives the ranges from the stated versions instead", %{
      poc: poc,
      dead_case: case_record,
      dead_package: package
    } do
      mark_unreachable(package, poc)

      result = render!(case_record, poc)

      refute Enum.any?(result.blockers, &(&1 =~ "cannot resolve versions"))
      refute Enum.any?(result.blockers, &(&1 =~ "derived no affected versions"))

      assert %{"versions" => [%{"version" => "0.1.0", "lessThan" => "*"}]} =
               result |> cna() |> hex_entry()
    end

    test "the commit links stay listed and are tagged broken", %{
      poc: poc,
      dead_case: case_record,
      dead_package: package
    } do
      mark_unreachable(package, poc)

      reference =
        result_reference(render!(case_record, poc), "#{@dead_repo}/commit/#{@dead_intro_sha}")

      assert reference["tags"] == ["related", "broken-link"]
    end

    test "a reachable repository tags nothing broken", %{poc: poc, case: case_record} do
      reference =
        result_reference(render!(case_record, poc), "#{@repo}/commit/#{@fix_sha}")

      assert reference["tags"] == ["patch"]
    end

    test "declaring it without any stated version still blocks", %{poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "esaml, commits only"})

      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "dropbox",
          product: "esaml",
          repo_url: @dead_repo,
          repo_unreachable: true
        })

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "hex",
          name: "esaml"
        },
        actor: poc
      )

      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :introduced,
          commit_sha: @dead_intro_sha
        },
        actor: poc
      )

      result = render!(case_record, poc)

      assert Enum.any?(result.blockers, &(&1 =~ "no version boundaries were given"))
    end
  end

  describe "forge handling on git channels" do
    setup %{poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Forge case"})
      %{forge_case: case_record}
    end

    defp git_entry(poc, case_record, repo_url) do
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "acme",
        product: "acme_lib",
        repo_url: repo_url
      })

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      result = render!(case_record, poc)

      # The implicit forge entry is the package's last (here: only) entry.
      List.last(cna(result)["affected"])
    end

    test "the forge entry derives from the repository URL, .git suffix stripped", %{
      poc: poc,
      forge_case: case_record
    } do
      entry = git_entry(poc, case_record, "https://github.com/acme/acme_lib.git")

      assert entry["packageName"] == "acme/acme_lib"
      assert entry["packageURL"] == "pkg:github/acme/acme_lib"
      assert entry["collectionURL"] == "https://github.com"
      assert entry["repo"] == "https://github.com/acme/acme_lib.git"
    end

    # gitlab has no registered purl type, so it takes the generic one with the
    # repository in vcs_url rather than an invented pkg:gitlab.
    test "a forge without a purl type of its own becomes pkg:generic", %{
      poc: poc,
      forge_case: case_record
    } do
      entry = git_entry(poc, case_record, "https://gitlab.com/group/subgroup/acme_lib")

      assert entry["collectionURL"] == "https://gitlab.com"
      assert entry["packageName"] == "acme_lib"

      assert entry["packageURL"] ==
               "pkg:generic/acme_lib?vcs_url=git%2Bhttps:%2F%2Fgitlab.com%2Fgroup%2Fsubgroup%2Facme_lib"
    end

    test "a self-hosted forge is generic too, carrying its repository", %{
      poc: poc,
      forge_case: case_record
    } do
      entry = git_entry(poc, case_record, "https://git.sr.ht/~acme/acme_lib")

      assert entry["collectionURL"] == "https://git.sr.ht"
      assert entry["packageName"] == "acme_lib"
      assert entry["packageURL"] =~ "pkg:generic/acme_lib?vcs_url="
      assert entry["repo"] == "https://git.sr.ht/~acme/acme_lib"
    end

    test "an oci entry names the repository path, which ends in the image", %{
      poc: poc,
      forge_case: case_record
    } do
      package =
        Fixtures.add_affected_package(poc, case_record, %{vendor: "acme", product: "acme_lib"})

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "oci",
          name: "acme_lib",
          qualifiers: %{"repository_url" => "ghcr.io/acme/acme_lib"}
        },
        actor: poc
      )

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)

      entry =
        Enum.find(
          cna(render!(case_record, poc))["affected"],
          &(&1["collectionURL"] == "https://ghcr.io")
        )

      assert entry["packageName"] == "acme/acme_lib"
      assert entry["packageURL"] == "pkg:oci/acme_lib?repository_url=ghcr.io%2Facme%2Facme_lib"
    end

    defp commit_reference(poc, case_record, repo_url, sha) do
      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "acme",
          product: "acme_commit_lib",
          repo_url: repo_url
        })

      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :fixed,
          commit_sha: sha
        },
        actor: poc
      )

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      result = render!(case_record, poc)

      result |> cna() |> Map.fetch!("references") |> Enum.find(&String.ends_with?(&1["url"], sha))
    end

    test "a GitLab commit link uses GitLab's /-/commit/ path, .git suffix stripped", %{
      poc: poc,
      forge_case: case_record
    } do
      sha = "2222222222222222222222222222222222222222"

      reference =
        commit_reference(poc, case_record, "https://gitlab.com/group/acme_commit_lib.git", sha)

      assert reference["url"] == "https://gitlab.com/group/acme_commit_lib/-/commit/#{sha}"
      assert reference["name"] =~ "group/acme_commit_lib"
    end

    test "an unrecognized forge gets no commit reference rather than a guessed-at one", %{
      poc: poc,
      forge_case: case_record
    } do
      sha = "3333333333333333333333333333333333333333"

      refute commit_reference(poc, case_record, "https://example.com/team/acme_lib", sha)
    end

    test "a package without a repository gets no repository channel", %{
      poc: poc,
      forge_case: case_record
    } do
      package =
        Fixtures.add_affected_package(poc, case_record, %{repo_url: nil, product: "service-only"})

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          kind: :service,
          domain: "acme.example"
        },
        actor: poc
      )

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      result = render!(case_record, poc)

      assert [entry] = cna(result)["affected"]
      assert entry["packageName"] == "acme.example"
      assert entry["collectionURL"] == "https://acme.example"
      refute Map.has_key?(entry, "packageURL")
    end
  end

  describe "per-channel program scoping" do
    setup %{poc: poc} do
      case_record = Fixtures.open_case(poc, %{title: "Scoping case"})
      %{scoping_case: case_record}
    end

    defp otp_package(poc, case_record, applications, program_files) do
      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "Erlang",
          product: "OTP",
          repo_url: "https://github.com/erlang/otp",
          program_files: program_files
        })

      for {application, subpath} <- applications do
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            purl_type: "otp",
            name: application,
            subpath: subpath,
            version_type: :otp
          },
          actor: poc
        )
      end

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      result = render!(case_record, poc)
      cna(result)["affected"]
    end

    test "pkg:otp entries list only their application's files, prefix stripped", %{
      poc: poc,
      scoping_case: case_record
    } do
      # Modelled after CVE-2026-48858: ftp code moved out of inets.
      [ftp, inets, git] =
        otp_package(poc, case_record, [{"inets", "lib/inets"}, {"ftp", "lib/ftp"}], [
          %{
            path: "lib/inets/src/ftp/ftp_internal.erl",
            modules: ["ftp_internal"],
            routines: ["ftp_internal:handle_ctrl_result/2"]
          },
          %{
            path: "lib/ftp/src/ftp_internal.erl",
            modules: ["ftp_internal"],
            routines: ["ftp_internal:handle_ctrl_result/2"]
          }
        ])

      assert inets["programFiles"] == ["src/ftp/ftp_internal.erl"]
      assert inets["modules"] == ["ftp_internal"]
      assert ftp["programFiles"] == ["src/ftp_internal.erl"]

      # The git entry keeps every file under its full path; shared
      # modules/routines dedupe.
      assert git["programFiles"] == [
               "lib/inets/src/ftp/ftp_internal.erl",
               "lib/ftp/src/ftp_internal.erl"
             ]

      assert git["modules"] == ["ftp_internal"]
      assert git["programRoutines"] == [%{"name" => "ftp_internal:handle_ctrl_result/2"}]
    end

    test "erts files live under erts/, not lib/erts/", %{poc: poc, scoping_case: case_record} do
      [erts, git] =
        otp_package(poc, case_record, [{"erts", "erts"}], [
          %{path: "erts/emulator/drivers/common/inet_drv.c", modules: ["inet_drv"]}
        ])

      assert erts["programFiles"] == ["emulator/drivers/common/inet_drv.c"]
      assert erts["modules"] == ["inet_drv"]
      assert git["programFiles"] == ["erts/emulator/drivers/common/inet_drv.c"]
    end

    test "pkg:otp channels of single-application repos keep every file as-is", %{
      poc: poc,
      scoping_case: case_record
    } do
      # rebar3-style: the repository root is the application, no lib/<app>/.
      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "erlang",
          product: "rebar3",
          repo_url: "https://github.com/erlang/rebar3",
          program_files: [%{path: "apps/rebar/src/rebar3.erl", modules: ["rebar3"]}]
        })

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "otp",
          name: "rebar3"
        },
        actor: poc
      )

      case_record = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      result = render!(case_record, poc)

      assert [rebar3, git] = cna(result)["affected"]
      assert rebar3["programFiles"] == ["apps/rebar/src/rebar3.erl"]
      assert git["programFiles"] == ["apps/rebar/src/rebar3.erl"]
    end
  end

  describe "the :preview / :validation calculations" do
    test "preview reports the container and blockers without publishing", %{
      poc: poc,
      case: case_record
    } do
      preview = Cases.get_case!(case_record.id, load: [:preview], actor: poc).preview

      assert preview.blockers == []

      assert get_in(preview.cve_record, ["containers", "cna", "providerMetadata", "shortName"]) ==
               "EEF"

      assert Ash.get!(Cases.Case, case_record.id, authorize?: false).state == :draft
    end

    test "refresh_case_derivation returns the fresh preview when loaded", %{poc: poc} do
      # A package whose derivation has never been cached: refreshing with the
      # preview loaded must return the derived ranges in one call, so callers
      # confirm the refresh worked without a follow-up render_case_preview.
      case_record = Fixtures.open_case(poc, %{title: "Refresh returns preview"})

      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "acme",
          product: "acme_lib",
          repo_url: @repo
        })

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "hex",
          name: "acme_lib"
        },
        actor: poc
      )

      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :introduced,
          commit_sha: @intro_sha
        },
        actor: poc
      )

      Cases.add_version_event!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          event: :fixed,
          commit_sha: @fix_sha
        },
        actor: poc
      )

      {:ok, refreshed} = Cases.refresh_case_derivation(case_record, load: [:preview], actor: poc)

      assert refreshed.preview.blockers == []

      hex =
        Enum.find(
          refreshed.preview.cve_record["containers"]["cna"]["affected"],
          &(&1["packageName"] == "acme_lib")
        )

      assert hex["versions"] == [
               %{
                 "lessThan" => "2.10.0",
                 "status" => "affected",
                 "version" => "1.0.0",
                 "versionType" => "semver"
               }
             ]
    end

    test "validation reports the schema/cvelint/hex result", %{poc: poc, case: case_record} do
      result = Cases.get_case!(case_record.id, load: [:validation], actor: poc).validation

      assert result.valid == true
      assert result.errors == []
    end

    test "preview assembles a full record with a placeholder ID before assignment", %{poc: poc} do
      # A case with no CVE record/ID assigned yet.
      case_record = Fixtures.open_case(poc, %{title: "Unassigned"})

      preview = Cases.get_case!(case_record.id, load: [:preview], actor: poc).preview

      # The full CVE 5.x envelope is present even without a real ID, so
      # validation can run without hand-wrapping the container.
      assert get_in(preview.cve_record, ["cveMetadata", "cveId"]) == "CVE-0000-0000"
      assert get_in(preview.cve_record, ["containers", "cna"])

      result = Cases.get_case!(case_record.id, load: [:validation], actor: poc).validation
      assert %Varsel.CVE.CveValidation.Result{} = result
    end

    test "preview is gated by the case read policy, not just actor presence", %{case: case_record} do
      # A logged-in user with no role and no assignment to this case: the
      # :preview calculation must be unreachable because the case itself is.
      outsider = Fixtures.register_user("preview_outsider", :supporter)

      assert {:error, get_error} =
               Ash.get(Cases.Case, case_record.id, load: [:preview], actor: outsider)

      assert Enum.any?(List.wrap(get_error.errors), &match?(%NotFound{}, &1))
    end
  end
end
