# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.ProposalSpecializedTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Invalid
  alias Varsel.Cases
  alias Varsel.Cases.Proposal
  alias Varsel.Fixtures

  setup do
    poc = Fixtures.register_user("specialized_poc", :poc)
    case_record = Fixtures.open_case(poc, %{title: "Original title"})

    %{poc: poc, case: case_record}
  end

  describe "set actions" do
    test "propose_title sets field_name + envelope", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_title!(%{case_id: case_record.id, value: "Better title"}, actor: poc)

      assert proposal.target == :case
      assert proposal.operation == :set
      assert proposal.field_name == "title"
      assert proposal.proposed_value == %{"value" => "Better title"}
      assert proposal.author_id == poc.id
    end

    test "propose_workarounds targets the right field", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_workarounds!(%{case_id: case_record.id, value: "disable ssh"}, actor: poc)

      assert proposal.field_name == "workarounds_md"
      assert proposal.proposed_value == %{"value" => "disable ssh"}
    end

    test "propose_technical_analysis and propose_proof_of_concept target their fields", %{
      poc: poc,
      case: case_record
    } do
      analysis =
        Cases.propose_technical_analysis!(
          %{case_id: case_record.id, value: "The token is never revoked."},
          actor: poc
        )

      poc_proposal =
        Cases.propose_proof_of_concept!(
          %{case_id: case_record.id, value: "1. Log out.\n2. Replay the cookie."},
          actor: poc
        )

      assert analysis.field_name == "technical_analysis_md"
      assert poc_proposal.field_name == "proof_of_concept_md"

      Cases.accept_case_proposal!(analysis, %{}, actor: poc)
      Cases.accept_case_proposal!(poc_proposal, %{}, actor: poc)

      reloaded = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      assert reloaded.technical_analysis_md == "The token is never revoked."
      assert reloaded.proof_of_concept_md == "1. Log out.\n2. Replay the cookie."
    end

    test "propose_internal_notes applies to the case on accept", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_internal_notes!(
          %{case_id: case_record.id, value: "Waiting on the **backport**."},
          actor: poc
        )

      assert proposal.field_name == "internal_notes"
      assert proposal.proposed_value == %{"value" => "Waiting on the **backport**."}

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      reloaded = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      assert reloaded.internal_notes == "Waiting on the **backport**."
    end

    test "internal notes stay out of the rendered record", %{poc: poc, case: case_record} do
      Cases.edit_case!(case_record, %{internal_notes: "not for publication"}, actor: poc)

      %{preview: preview} =
        Cases.Case
        |> Ash.get!(case_record.id, authorize?: false)
        |> Ash.load!([:preview], authorize?: false)

      refute preview.cve_record |> Jason.encode!() |> String.contains?("not for publication")
    end

    test "propose_metric_cvss casts the vector through the real type", %{
      poc: poc,
      case: case_record
    } do
      old = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
      vector = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N"
      metric = Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: old}, actor: poc)

      proposal =
        Cases.propose_metric_cvss!(
          %{case_id: case_record.id, target_id: metric.id, value: vector},
          actor: poc
        )

      assert proposal.field_name == "cvss_v4"
      # The envelope stores the plain vector string (not the dumped CVSS map);
      # score/severity/version are derived when it re-casts on accept.
      assert proposal.proposed_value["value"] == vector

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)
      assert Ash.get!(Cases.CaseMetric, metric.id, authorize?: false).cvss_v4.vector == vector
    end

    test "propose_metric_cvss rejects a malformed vector at the argument layer", %{
      poc: poc,
      case: case_record
    } do
      metric =
        Cases.add_case_metric!(
          %{
            case_id: case_record.id,
            cvss_v4: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
          },
          actor: poc
        )

      assert {:error, _error} =
               Cases.propose_metric_cvss(
                 %{case_id: case_record.id, target_id: metric.id, value: "not-a-vector"},
                 actor: poc
               )
    end

    test "propose_metric adds a scenario score on accept", %{poc: poc, case: case_record} do
      vector = "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
      scenario = "Built without stack protection"

      proposal =
        Cases.propose_metric!(
          %{case_id: case_record.id, scenario: scenario, cvss_v4: vector},
          actor: poc
        )

      assert proposal.proposed_value == %{
               "value" => %{"scenario" => scenario, "cvss_v4" => vector}
             }

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert [%{scenario: ^scenario, cvss_v4: %{vector: ^vector}}] =
               Cases.list_case_metrics!(query: [filter: [case_id: case_record.id]], actor: poc)
    end

    test "propose_metric defaults to the GENERAL scenario", %{poc: poc, case: case_record} do
      vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
      proposal = Cases.propose_metric!(%{case_id: case_record.id, cvss_v4: vector}, actor: poc)

      assert proposal.proposed_value == %{
               "value" => %{"scenario" => "GENERAL", "cvss_v4" => vector}
             }
    end

    test "propose_metric_scenario renames a scenario on accept", %{poc: poc, case: case_record} do
      metric =
        Cases.add_case_metric!(
          %{
            case_id: case_record.id,
            cvss_v4: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
          },
          actor: poc
        )

      proposal =
        Cases.propose_metric_scenario!(
          %{case_id: case_record.id, target_id: metric.id, value: "Local attacker"},
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)
      assert Ash.get!(Cases.CaseMetric, metric.id, authorize?: false).scenario == "Local attacker"
    end

    test "propose_delete removes a scenario score on accept", %{poc: poc, case: case_record} do
      metric =
        Cases.add_case_metric!(
          %{
            case_id: case_record.id,
            cvss_v4: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
          },
          actor: poc
        )

      proposal =
        Cases.propose_delete!(%{case_id: case_record.id, target: :metric, target_id: metric.id},
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)
      assert [] = Cases.list_case_metrics!(query: [filter: [case_id: case_record.id]], actor: poc)
    end

    test "propose_tlp applies to the case on accept", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_tlp!(
          %{case_id: case_record.id, value: %{label: :amber, caveat: "The security WG only."}},
          actor: poc
        )

      assert proposal.field_name == "tlp"

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert %Varsel.Cases.Case.Tlp{label: :amber, caveat: "The security WG only."} =
               Ash.get!(Cases.Case, case_record.id, authorize?: false).tlp
    end

    test "propose_planned_disclosure applies to the case on accept", %{
      poc: poc,
      case: case_record
    } do
      proposal =
        Cases.propose_planned_disclosure!(
          %{case_id: case_record.id, value: ~U[2030-03-01 12:00:00Z]},
          actor: poc
        )

      assert proposal.field_name == "planned_disclosure_at"

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.Case, case_record.id, authorize?: false).planned_disclosure_at ==
               ~U[2030-03-01 12:00:00Z]
    end

    test "propose_discovery rejects a bad enum at the argument layer", %{
      poc: poc,
      case: case_record
    } do
      assert {:error, _error} =
               Cases.propose_discovery(
                 %{case_id: case_record.id, value: "not_a_discovery"},
                 actor: poc
               )
    end
  end

  describe "clearing an optional field" do
    setup %{poc: poc, case: case_record} do
      Cases.edit_case!(case_record, %{workarounds_md: "disable ssh"}, actor: poc)

      :ok
    end

    test "propose_workarounds accepts an explicit nil and clears the field on accept", %{
      poc: poc,
      case: case_record
    } do
      proposal = Cases.propose_workarounds!(%{case_id: case_record.id, value: nil}, actor: poc)

      assert proposal.field_name == "workarounds_md"
      assert proposal.proposed_value == %{"value" => nil}

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      reloaded = Ash.get!(Cases.Case, case_record.id, authorize?: false)
      assert is_nil(reloaded.workarounds_md)
    end

    test "propose_workarounds still rejects an omitted value argument", %{
      poc: poc,
      case: case_record
    } do
      assert {:error, error} = Cases.propose_workarounds(%{case_id: case_record.id}, actor: poc)
      assert Enum.any?(error.errors, &(&1.field == :value))
    end

    test "propose_description still requires a value", %{poc: poc, case: case_record} do
      assert {:error, _error} =
               Cases.propose_description(%{case_id: case_record.id, value: nil}, actor: poc)
    end
  end

  describe "insert actions" do
    test "propose_credit packs the credit payload", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_credit!(
          %{case_id: case_record.id, name: "Jane Doe", credit_types: [:finder, :analyst]},
          actor: poc
        )

      assert proposal.target == :credit
      assert proposal.operation == :insert
      assert is_nil(proposal.field_name)

      # Enum atoms serialize to strings in the JSON envelope.
      assert proposal.proposed_value == %{
               "value" => %{"name" => "Jane Doe", "credit_types" => ["finder", "analyst"]}
             }
    end

    test "propose_weakness carries only cwe_id", %{poc: poc, case: case_record} do
      proposal = Cases.propose_weakness!(%{case_id: case_record.id, cwe_id: 79}, actor: poc)

      assert proposal.target == :weakness
      assert proposal.proposed_value == %{"value" => %{"cwe_id" => 79}}
    end

    test "propose_impact carries only capec_id", %{poc: poc, case: case_record} do
      proposal = Cases.propose_impact!(%{case_id: case_record.id, capec_id: 66}, actor: poc)

      assert proposal.target == :impact
      assert proposal.proposed_value == %{"value" => %{"capec_id" => 66}}
    end

    test "propose_impact carries the description into the created row", %{
      poc: poc,
      case: case_record
    } do
      Fixtures.seed_attack_pattern(66, "SQL Injection")

      proposal =
        Cases.propose_impact!(
          %{case_id: case_record.id, capec_id: 66, description_md: "Reads **any** table."},
          actor: poc
        )

      assert proposal.proposed_value == %{
               "value" => %{"capec_id" => 66, "description_md" => "Reads **any** table."}
             }

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert [%{capec_id: 66, description_md: "Reads **any** table."}] =
               Cases.list_case_impacts!(query: [filter: [case_id: case_record.id]], actor: poc)
    end

    test "propose_impact_description sets the field of an existing impact on accept", %{
      poc: poc,
      case: case_record
    } do
      Fixtures.seed_attack_pattern(66, "SQL Injection")
      impact = Cases.add_case_impact!(%{case_id: case_record.id, capec_id: 66}, actor: poc)

      proposal =
        Cases.propose_impact_description!(
          %{case_id: case_record.id, target_id: impact.id, value: "Reads **any** table."},
          actor: poc
        )

      assert proposal.target == :impact
      assert proposal.operation == :set
      assert proposal.field_name == "description_md"

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.CaseImpact, impact.id, authorize?: false).description_md ==
               "Reads **any** table."
    end

    test "propose_reference omits the nil tags argument", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_reference!(
          %{case_id: case_record.id, url: "https://example.com/advisory"},
          actor: poc
        )

      assert proposal.target == :reference
      assert proposal.proposed_value == %{"value" => %{"url" => "https://example.com/advisory"}}
    end

    test "propose_reference keeps supplied tags", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_reference!(
          %{
            case_id: case_record.id,
            url: "https://example.com/advisory",
            tags: ["vendor-advisory"]
          },
          actor: poc
        )

      assert proposal.proposed_value["value"]["tags"] == ["vendor-advisory"]
    end

    test "propose_version_event addresses a package via target_id", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)
      sha = String.duplicate("a", 40)

      proposal =
        Cases.propose_version_event!(
          %{case_id: case_record.id, target_id: package.id, event: :fixed, commit_sha: sha},
          actor: poc
        )

      assert proposal.target == :version_event
      assert proposal.target_id == package.id
      assert proposal.proposed_value == %{"value" => %{"event" => "fixed", "commit_sha" => sha}}
    end

    test "propose_version_event scopes a date boundary to a channel on accept", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record, %{repo_url: nil})

      channel =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            kind: :service,
            domain: "hex.pm"
          },
          actor: poc
        )

      proposal =
        Cases.propose_version_event!(
          %{
            case_id: case_record.id,
            target_id: package.id,
            event: :introduced,
            version: "2025-10-18",
            package_channel_id: channel.id
          },
          actor: poc
        )

      accepted = Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      event = Ash.get!(Varsel.Cases.VersionEvent, accepted.applied_target_id, actor: poc)
      assert event.package_channel_id == channel.id
      assert event.version == "2025-10-18"
    end

    test "propose_package_channel addresses a package via target_id", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_package_channel!(
          %{case_id: case_record.id, target_id: package.id, purl_type: :hex, name: "acme_lib"},
          actor: poc
        )

      assert proposal.target == :package_channel
      assert proposal.target_id == package.id

      assert proposal.proposed_value == %{
               "value" => %{"purl_type" => "hex", "name" => "acme_lib"}
             }
    end

    test "propose_affected_package packs vendor/product", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_affected_package!(
          %{case_id: case_record.id, vendor: "acme", product: "acme_lib"},
          actor: poc
        )

      assert proposal.target == :affected_package

      assert proposal.proposed_value == %{
               "value" => %{"vendor" => "acme", "product" => "acme_lib"}
             }
    end

    test "propose_affected_package packs repo_unreachable", %{poc: poc, case: case_record} do
      proposal =
        Cases.propose_affected_package!(
          %{
            case_id: case_record.id,
            vendor: "dropbox",
            product: "esaml",
            repo_url: "https://github.com/dropbox/esaml",
            repo_unreachable: true
          },
          actor: poc
        )

      assert proposal.proposed_value["value"]["repo_unreachable"] == true
    end

    test "propose_affected_package packs inline channels and version events", %{
      poc: poc,
      case: case_record
    } do
      sha = String.duplicate("a", 40)

      proposal =
        Cases.propose_affected_package!(
          %{
            case_id: case_record.id,
            vendor: "acme",
            product: "acme_lib",
            channels: [%{purl_type: "hex", name: "acme_lib"}],
            version_events: [%{event: :introduced, commit_sha: sha}]
          },
          actor: poc
        )

      payload = proposal.proposed_value["value"]
      assert [%{"purl_type" => "hex", "name" => "acme_lib"}] = payload["channels"]
      assert [%{"event" => "introduced", "commit_sha" => ^sha}] = payload["version_events"]
    end

    test "propose_affected_package rejects a malformed inline channel at propose time", %{
      poc: poc,
      case: case_record
    } do
      assert {:error, _} =
               Cases.propose_affected_package(
                 %{
                   case_id: case_record.id,
                   vendor: "acme",
                   product: "acme_lib",
                   # purl_type is required on a channel.
                   channels: [%{name: "acme_lib"}]
                 },
                 actor: poc
               )
    end

    test "accepting a package proposal creates the package with its children", %{
      poc: poc,
      case: case_record
    } do
      sha = String.duplicate("a", 40)

      proposal =
        Cases.propose_affected_package!(
          %{
            case_id: case_record.id,
            vendor: "acme",
            product: "acme_lib",
            repo_url: "https://github.com/acme/acme_lib",
            channels: [%{purl_type: "hex", name: "acme_lib"}],
            version_events: [
              %{event: :introduced, version: "0"},
              %{event: :fixed, commit_sha: sha}
            ]
          },
          actor: poc
        )

      accepted = Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      package =
        Ash.get!(Cases.AffectedPackage, accepted.applied_target_id,
          load: [:channels, :version_events],
          authorize?: false
        )

      assert package.product == "acme_lib"

      assert [%{purl_type: "hex", name: "acme_lib"}, %{purl_type: "github", name: "acme_lib"}] =
               package.channels

      assert MapSet.new(package.version_events, & &1.event) == MapSet.new([:introduced, :fixed])
      assert Enum.all?(package.version_events, &(&1.affected_package_id == package.id))
    end
  end

  describe "preset insert actions" do
    test "propose_otp_affected_package carries a preset payload", %{poc: poc, case: case_record} do
      sha = String.duplicate("a", 40)

      proposal =
        Cases.propose_otp_affected_package!(
          %{case_id: case_record.id, applications: ["ssh"], introduced_commit: sha},
          actor: poc
        )

      assert proposal.target == :affected_package
      payload = proposal.proposed_value["value"]
      # Stored through the :map attribute, the preset atom round-trips as a string.
      assert payload["preset"] == "otp"
      assert payload["applications"] == ["ssh"]
      assert payload["introduced_commit"] == sha
    end

    test "propose_gleam_affected_package needs no applications", %{poc: poc, case: case_record} do
      sha = String.duplicate("b", 40)

      proposal =
        Cases.propose_gleam_affected_package!(
          %{case_id: case_record.id, introduced_commit: sha},
          actor: poc
        )

      payload = proposal.proposed_value["value"]
      assert payload["preset"] == "gleam"
      refute Map.has_key?(payload, "applications")
    end
  end

  describe "propose_affected_package_change" do
    test "sets the named field of an existing package once accepted", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_affected_package_change!(
          %{case_id: case_record.id, target_id: package.id, field: :product, value: "acme_core"},
          actor: poc
        )

      assert %{target: :affected_package, operation: :set, field_name: "product"} = proposal
      assert proposal.target_id == package.id
      assert proposal.proposed_value == %{"value" => "acme_core"}

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.AffectedPackage, package.id, authorize?: false).product == "acme_core"
    end

    test "takes a list value for program_files", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record)
      files = [%{"path" => "lib/acme.ex", "modules" => ["Acme"], "routines" => ["Acme.run/1"]}]

      proposal =
        Cases.propose_affected_package_change!(
          %{case_id: case_record.id, target_id: package.id, field: :program_files, value: files},
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert [%{path: "lib/acme.ex", modules: ["Acme"], routines: ["Acme.run/1"]}] =
               Ash.get!(Cases.AffectedPackage, package.id, authorize?: false).program_files
    end

    test "clears repo_url with an explicit null", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_affected_package_change!(
          %{case_id: case_record.id, target_id: package.id, field: :repo_url, value: nil},
          actor: poc
        )

      assert proposal.proposed_value == %{"value" => nil}
    end

    test "refuses a value the field cannot hold", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record)

      assert {:error, %Invalid{}} =
               Cases.propose_affected_package_change(
                 %{
                   case_id: case_record.id,
                   target_id: package.id,
                   field: :repo_url,
                   value: "http://example.com/x"
                 },
                 actor: poc
               )
    end

    test "refuses a package of another case", %{poc: poc, case: case_record} do
      other = Fixtures.open_case(poc, %{title: "Other"})
      package = Fixtures.add_affected_package(poc, other)

      assert {:error, %Invalid{}} =
               Cases.propose_affected_package_change(
                 %{case_id: case_record.id, target_id: package.id, field: :product, value: "x"},
                 actor: poc
               )
    end
  end

  describe "change actions on a package's children and the case's rows" do
    test "propose_package_channel_change sets a field of a channel", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      channel =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            kind: :package,
            purl_type: "hex",
            name: "acme_lib"
          },
          actor: poc
        )

      proposal =
        Cases.propose_package_channel_change!(
          %{case_id: case_record.id, target_id: channel.id, field: :tag_prefix, value: "v"},
          actor: poc
        )

      assert %{target: :package_channel, operation: :set, field_name: "tag_prefix"} = proposal
      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.PackageChannel, channel.id, authorize?: false).tag_prefix == "v"
    end

    test "propose_version_event_change sets a field of a boundary", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record, %{repo_url: nil})

      event =
        Cases.add_version_event!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            event: :fixed,
            version: "1.2.3"
          },
          actor: poc
        )

      proposal =
        Cases.propose_version_event_change!(
          %{case_id: case_record.id, target_id: event.id, field: :version, value: "1.2.4"},
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.VersionEvent, event.id, authorize?: false).version == "1.2.4"
    end

    test "propose_version_event_change refuses a malformed commit SHA", %{
      poc: poc,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record, %{repo_url: nil})

      event =
        Cases.add_version_event!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            event: :fixed,
            version: "1.2.3"
          },
          actor: poc
        )

      assert {:error, %Invalid{}} =
               Cases.propose_version_event_change(
                 %{
                   case_id: case_record.id,
                   target_id: event.id,
                   field: :commit_sha,
                   value: "not-a-sha"
                 },
                 actor: poc
               )
    end

    test "propose_reference_change sets a field of a reference", %{poc: poc, case: case_record} do
      reference =
        Cases.add_case_reference!(
          %{case_id: case_record.id, url: "https://example.com/advisory", tags: ["patch"]},
          actor: poc
        )

      proposal =
        Cases.propose_reference_change!(
          %{
            case_id: case_record.id,
            target_id: reference.id,
            field: :tags,
            value: ["vendor-advisory"]
          },
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.CaseReference, reference.id, authorize?: false).tags == [
               "vendor-advisory"
             ]
    end

    test "propose_credit_change sets a field of a credit", %{poc: poc, case: case_record} do
      credit =
        Cases.add_case_credit!(
          %{case_id: case_record.id, name: "Ana Lima", credit_types: [:finder]},
          actor: poc
        )

      proposal =
        Cases.propose_credit_change!(
          %{
            case_id: case_record.id,
            target_id: credit.id,
            field: :credit_types,
            value: ["finder", "analyst"]
          },
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert Ash.get!(Cases.CaseCredit, credit.id, authorize?: false).credit_types == [
               :finder,
               :analyst
             ]
    end
  end

  describe "propose_delete" do
    test "stamps the runtime target and packs no payload", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_delete!(
          %{case_id: case_record.id, target: :affected_package, target_id: package.id},
          actor: poc
        )

      assert proposal.target == :affected_package
      assert proposal.operation == :delete
      assert proposal.target_id == package.id
      assert is_nil(proposal.proposed_value)
    end

    test "an accepted delete removes the row", %{poc: poc, case: case_record} do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_delete!(
          %{case_id: case_record.id, target: :affected_package, target_id: package.id},
          actor: poc
        )

      Cases.accept_case_proposal!(proposal, %{}, actor: poc)

      assert {:error, _} = Ash.get(Cases.AffectedPackage, package.id, authorize?: false)
    end
  end

  test "accepting a typed insert creates the row", %{poc: poc, case: case_record} do
    proposal =
      Cases.propose_reference!(
        %{case_id: case_record.id, url: "https://example.com/advisory", tags: ["patch"]},
        actor: poc
      )

    accepted = Cases.accept_case_proposal!(proposal, %{}, actor: poc)

    reference = Ash.get!(Cases.CaseReference, accepted.applied_target_id, authorize?: false)
    assert reference.url == "https://example.com/advisory"
    assert reference.case_id == case_record.id
    assert %Proposal{state: :accepted} = accepted
  end
end
