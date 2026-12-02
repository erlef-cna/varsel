# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.CveValidationTest do
  use Varsel.DataCase, async: false

  alias Varsel.CVE
  alias Varsel.CVE.CveValidation

  @org_id "b33eab0a-aa47-4189-b7ec-b71bbfeee3e3"

  @valid_cve_json %{
    "dataType" => "CVE_RECORD",
    "dataVersion" => "5.1",
    "cveMetadata" => %{
      "cveId" => "CVE-2025-12345",
      "assignerOrgId" => @org_id,
      "assignerShortName" => "EEF",
      "state" => "PUBLISHED"
    },
    "containers" => %{
      "cna" => %{
        "providerMetadata" => %{"orgId" => @org_id},
        "title" => "Test vulnerability",
        "descriptions" => [
          %{
            "lang" => "en",
            "value" => "A test vulnerability in test_lib allowing denial of service."
          }
        ],
        "affected" => [
          %{
            "vendor" => "Erlang Ecosystem Foundation",
            "product" => "test_lib",
            "packageURL" => "pkg:hex/test_lib@1.0.0",
            "defaultStatus" => "unaffected",
            "versions" => [
              %{
                "version" => "0",
                "lessThan" => "1.2.3",
                "status" => "affected",
                "versionType" => "semver"
              }
            ]
          }
        ],
        "references" => [%{"url" => "https://example.com/advisory"}],
        "metrics" => [
          %{
            "cvssV4_0" => %{
              "version" => "4.0",
              "vectorString" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
              "baseScore" => 8.7,
              "baseSeverity" => "HIGH"
            }
          }
        ],
        "problemTypes" => [
          %{
            "descriptions" => [
              %{"cweId" => "CWE-400", "description" => "CWE-400", "lang" => "en", "type" => "CWE"}
            ]
          }
        ],
        "impacts" => [
          %{
            "capecId" => "CAPEC-125",
            "descriptions" => [%{"lang" => "en", "value" => "CAPEC-125"}]
          }
        ]
      }
    }
  }

  setup do
    Application.put_env(:varsel, :hex_stub_packages, ["test_lib"])
    on_exit(fn -> Application.delete_env(:varsel, :hex_stub_packages) end)
  end

  test "a valid record passes all validators" do
    assert %{valid: true, errors: []} = CVE.validate_cve_record!(@valid_cve_json)
  end

  test "schema violations are reported" do
    invalid = put_in(@valid_cve_json, ["cveMetadata", "state"], "BOGUS")

    assert %{valid: false, errors: errors} = CVE.validate_cve_record!(invalid)
    assert Enum.any?(errors, &(&1.source == :schema))
  end

  test "the EEF policy validator flags missing title, CVSS v4, id, CWE and CAPEC" do
    stripped =
      @valid_cve_json
      |> update_in(["containers", "cna"], &Map.drop(&1, ~w(title metrics problemTypes impacts)))
      |> put_in(["cveMetadata", "cveId"], "CVE-0000-0000")

    assert %{valid: false, errors: errors} = CVE.validate_cve_record_eef!(stripped)
    by_code = Map.new(errors, &{&1.code, &1.message})
    assert by_code["EEF001"] == "title is missing"
    assert by_code["EEF002"] == "CVSS v4 vector for the GENERAL scenario is missing"
    assert by_code["EEF003"] == "no CVE ID assigned"
    assert by_code["EEF004"] == "no CWE weakness recorded"
    assert by_code["EEF005"] == "no CAPEC attack pattern recorded"
  end

  test "the EEF policy validator reads a metric without scenarios as GENERAL" do
    assert %{valid: true} = CVE.validate_cve_record_eef!(@valid_cve_json)

    general =
      update_in(@valid_cve_json, ["containers", "cna", "metrics"], fn [metric] ->
        [Map.put(metric, "scenarios", [%{"lang" => "en", "value" => "GENERAL"}])]
      end)

    assert %{valid: true} = CVE.validate_cve_record_eef!(general)
  end

  test "the EEF policy validator flags a record whose only CVSS v4 metric has another scenario" do
    scenario_only =
      update_in(@valid_cve_json, ["containers", "cna", "metrics"], fn [metric] ->
        [Map.put(metric, "scenarios", [%{"lang" => "en", "value" => "Local attacker"}])]
      end)

    assert %{valid: false, errors: [%{code: "EEF002"}]} =
             CVE.validate_cve_record_eef!(scenario_only)
  end

  test "the EEF policy validator accepts a real CVE ID" do
    assert %{valid: true, errors: []} = CVE.validate_cve_record_eef!(@valid_cve_json)
  end

  test "the EEF policy validator flags a v-prefixed semver version" do
    invalid =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "versions", Access.at(0), "version"],
        "v0.3.0"
      )

    assert %{valid: false, errors: errors} = CVE.validate_cve_record_eef!(invalid)
    assert [%{code: "EEF006", message: message, path: path}] = errors
    assert message =~ ~s("v0.3.0")
    assert path == "containers.cna.affected[0].versions[0].version"
  end

  test "the EEF policy validator flags a v-prefixed semver version in a changes entry" do
    invalid =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "versions", Access.at(0), "changes"],
        [%{"at" => "v1.1.0", "status" => "unaffected"}]
      )

    assert %{valid: false, errors: errors} = CVE.validate_cve_record_eef!(invalid)

    assert [%{code: "EEF006", path: "containers.cna.affected[0].versions[0].changes[0].at"}] =
             errors
  end

  test "the EEF policy validator accepts the 0 and * semver sentinels and non-semver version types" do
    record =
      update_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "versions"],
        fn versions ->
          versions ++
            [
              %{
                "version" => "abc1234",
                "lessThan" => "def5678",
                "status" => "affected",
                "versionType" => "git"
              }
            ]
        end
      )

    assert %{valid: true, errors: []} = CVE.validate_cve_record_eef!(record)
  end

  describe "the bounds of one call" do
    test "a record over the size limit is refused by every validator, with none run" do
      user = Varsel.Fixtures.register_user("cve_validation_user")

      # 1 MiB is the default limit. The cvelint and hex.pm validators would
      # report this record if they ran.
      oversized =
        @valid_cve_json
        |> put_in(["containers", "cna", "x_padding"], String.duplicate("a", 1_048_576))
        |> put_in(["containers", "cna", "affected", Access.at(0), "packageURL"], "pkg:hex/absent")

      for validate <- [
            &CVE.validate_cve_record!/2,
            &CVE.validate_cve_record_schema!/2,
            &CVE.validate_cve_record_cvelint!/2,
            &CVE.validate_cve_record_hex_packages!/2,
            &CVE.validate_cve_record_eef!/2
          ] do
        assert %{valid: false, errors: [%{source: :schema, code: nil, message: message}]} =
                 validate.(oversized, actor: user)

        assert message == "record is too large (limit is 1048576 bytes)"
      end
    end

    test "a record that names more packages than the lookup limit is refused, with none looked up" do
      user = Varsel.Fixtures.register_user("cve_validation_user")

      # 20 is the default limit. Without the limit each absent package would
      # be a HEX001 finding.
      affected = for index <- 1..21, do: %{"packageURL" => "pkg:hex/absent_#{index}"}
      record = put_in(@valid_cve_json, ["containers", "cna", "affected"], affected)

      assert %{valid: false, errors: [%{source: :hex, code: "HEX002", message: message}]} =
               CVE.validate_cve_record_hex_packages!(record, actor: user)

      assert message ==
               "record names 21 hex.pm packages, more than the 20 one validation checks"
    end

    test "a record at the lookup limit is looked up" do
      user = Varsel.Fixtures.register_user("cve_validation_user")

      affected = for index <- 1..20, do: %{"packageURL" => "pkg:hex/absent_#{index}"}
      record = put_in(@valid_cve_json, ["containers", "cna", "affected"], affected)

      assert %{valid: false, errors: errors} =
               CVE.validate_cve_record_hex_packages!(record, actor: user)

      assert Enum.map(errors, & &1.code) == List.duplicate("HEX001", 20)
    end

    test "a role-less user validates a normal record" do
      user = Varsel.Fixtures.register_user("cve_validation_user")

      assert %{valid: true, errors: []} = CVE.validate_cve_record!(@valid_cve_json, actor: user)
    end
  end

  test "cvelint findings are reported" do
    # E004: descriptions must not have leading or trailing whitespace
    invalid =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "descriptions"],
        [%{"lang" => "en", "value" => "  A test vulnerability with stray whitespace.  "}]
      )

    assert %{valid: false, errors: errors} = CVE.validate_cve_record!(invalid)
    assert Enum.any?(errors, &(&1.source == :cvelint and &1.code == "E004"))
  end

  describe "EEF program notation" do
    defp with_program(files, modules, routines) do
      update_in(@valid_cve_json, ["containers", "cna", "affected", Access.at(0)], fn affected ->
        Map.merge(affected, %{
          "programFiles" => files,
          "modules" => modules,
          "programRoutines" => Enum.map(routines, &%{"name" => &1})
        })
      end)
    end

    defp eef_findings(record) do
      record
      |> CVE.validate_cve_record_eef!()
      |> Map.fetch!(:errors)
      |> Enum.map(&{&1.code, &1.path})
    end

    test "accepts Elixir, Erlang and Rust names in the notation of their files" do
      assert [] =
               eef_findings(
                 with_program(
                   ["lib/foo/parser.ex"],
                   ["'Elixir.Foo.Parser'"],
                   ["'Elixir.Foo.Parser':parse/2", "'Elixir.Foo.Parser':parse!/1"]
                 )
               )

      assert [] =
               eef_findings(
                 with_program(
                   ["lib/ssh/src/ssh_sftpd.erl"],
                   ["ssh_sftpd"],
                   ["ssh_sftpd:handle_op/4"]
                 )
               )

      assert [] =
               eef_findings(
                 with_program(
                   ["compiler-core/src/config.rs", "compiler-core/src/manifest.rs"],
                   ["compiler-core"],
                   [
                     "compiler_core::config::dependencies_map::deserialize",
                     "compiler_core::config::package_name::deserialize"
                   ]
                 )
               )
    end

    test "accepts each name of a mixed entry in the notation of one of its languages" do
      assert [] =
               eef_findings(
                 with_program(
                   ["native/comrak_nif/src/types/document.rs", "lib/mdex.ex"],
                   ["comrak_nif", "'Elixir.MDEx'"],
                   [
                     "comrak_nif::types::document::ex_document_to_comrak_ast",
                     "'Elixir.MDEx':to_html/1"
                   ]
                 )
               )
    end

    test "accepts the NIF wrapper in the entry of a Rust file" do
      assert [] =
               eef_findings(
                 with_program(
                   ["native/comrak_nif/src/lumis_adapter.rs"],
                   ["'Elixir.MDEx'", "comrak_nif"],
                   [
                     "comrak_nif::lumis_adapter::LumisAdapter::write_highlighted",
                     "'Elixir.MDEx':to_html/2"
                   ]
                 )
               )
    end

    test "flags an unquoted Elixir module" do
      assert [
               {"EEF007", "containers.cna.affected[0].modules[0]"},
               {"EEF009", "containers.cna.affected[0].programRoutines[0].name"}
             ] =
               eef_findings(
                 with_program(
                   ["lib/foo/parser.ex"],
                   ["Elixir.Foo.Parser"],
                   ["'Elixir.Foo.Parser':parse/2"]
                 )
               )
    end

    test "flags names outside the notation of the entry's languages" do
      assert [
               {"EEF007", "containers.cna.affected[0].modules[0]"},
               {"EEF008", "containers.cna.affected[0].programRoutines[0].name"},
               {"EEF008", "containers.cna.affected[0].programRoutines[1].name"}
             ] =
               eef_findings(
                 with_program(
                   ["src/lib.rs"],
                   ["Foo.Bar"],
                   ["Foo.bar/1", "bar"]
                 )
               )

      assert [{"EEF008", "containers.cna.affected[0].programRoutines[0].name"}] =
               eef_findings(with_program(["src/foo.erl"], ["foo"], ["Foo.bar/1"]))
    end

    test "flags a routine whose module is not in modules" do
      assert [{"EEF009", "containers.cna.affected[0].programRoutines[1].name"}] =
               eef_findings(
                 with_program(
                   ["src/foo.erl", "src/bar.hrl"],
                   ["foo"],
                   ["foo:run/0", "bar:run/0"]
                 )
               )

      assert [{"EEF009", "containers.cna.affected[0].programRoutines[0].name"}] =
               eef_findings(
                 with_program(["src/tokenizer.rs"], ["html5ever::tokenizer"], [
                   "CharRef::do_named"
                 ])
               )
    end

    test "matches quoted and unquoted spellings of the same Erlang atom" do
      assert [] = eef_findings(with_program(["src/foo.erl"], ["foo"], ["'foo':run/0"]))
    end

    test "skips the notation check when an entry has a file in another language" do
      assert [] =
               eef_findings(
                 with_program(
                   ["erts/emulator/beam/external.c", "erts/preloaded/src/erlang.erl"],
                   ["erlang", "external"],
                   ["erlang:binary_to_term/1", "dec_term"]
                 )
               )

      assert [{"EEF009", "containers.cna.affected[0].programRoutines[0].name"}] =
               eef_findings(
                 with_program(
                   ["erts/emulator/beam/external.c", "erts/preloaded/src/erlang.erl"],
                   ["external"],
                   ["erlang:binary_to_term/1"]
                 )
               )

      assert [] = eef_findings(with_program(["src/epmd_srv.c"], ["epmd_srv"], ["do_accept"]))
    end
  end

  test "missing hex packages are reported" do
    invalid =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "packageURL"],
        "pkg:hex/ghost_package"
      )

    assert %{valid: false, errors: errors} = CVE.validate_cve_record!(invalid)
    assert [%{source: :hex, code: "HEX001", message: message}] = errors
    assert message =~ "ghost_package"
  end

  test "namespaced (private org) hex purls are skipped" do
    record =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "packageURL"],
        "pkg:hex/acme/private_pkg"
      )

    assert %{valid: true} = CVE.validate_cve_record!(record)
  end

  test "non-hex purls are skipped" do
    record =
      put_in(
        @valid_cve_json,
        ["containers", "cna", "affected", Access.at(0), "packageURL"],
        "pkg:cargo/some_crate"
      )

    assert %{valid: true} = CVE.validate_cve_record!(record)
  end

  test "individual validator actions are exposed" do
    invalid = put_in(@valid_cve_json, ["cveMetadata", "state"], "BOGUS")

    assert %{valid: false} =
             CveValidation
             |> Ash.ActionInput.for_action(:validate_schema, %{cve_json: invalid})
             |> Ash.run_action!()

    assert %{valid: true} =
             CveValidation
             |> Ash.ActionInput.for_action(:validate_hex_packages, %{cve_json: invalid})
             |> Ash.run_action!()
  end
end
