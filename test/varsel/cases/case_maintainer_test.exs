# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseMaintainerTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias Varsel.Cases
  alias Varsel.Cases.AffectedPackage
  alias Varsel.CVE.CveRecord
  alias Varsel.Fixtures
  alias Varsel.Test.GitHubApi

  setup do
    poc = Fixtures.register_user("maintainer_poc", :poc)
    maintainer = Fixtures.register_user("case_maintainer")
    case_record = Fixtures.open_case(poc)

    Cases.assign_case_user!(
      %{case_id: case_record.id, user_id: maintainer.id, role: :maintainer},
      actor: poc
    )

    %{poc: poc, maintainer: maintainer, case: case_record}
  end

  describe "the repository URL" do
    test "a maintainer edits a package but not its repository URL", %{
      poc: poc,
      maintainer: maintainer,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      assert %{product: "acme_core"} =
               Cases.edit_affected_package!(package, %{product: "acme_core"}, actor: maintainer)

      assert {:error, %Forbidden{}} =
               Cases.edit_affected_package(package, %{repo_url: "https://github.com/evil/repo"}, actor: maintainer)

      assert Ash.get!(AffectedPackage, package.id, authorize?: false).repo_url ==
               "https://github.com/acme/acme_lib"
    end

    test "a maintainer proposes a repository URL, and only a supporter or POC accepts it", %{
      poc: poc,
      maintainer: maintainer,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_affected_package_change!(
          %{
            case_id: case_record.id,
            target_id: package.id,
            field: :repo_url,
            value: "https://github.com/acme/acme_core"
          },
          actor: maintainer
        )

      assert {:error, %Forbidden{}} =
               Cases.accept_case_proposal(proposal, %{}, actor: maintainer)

      assert %{state: :accepted} = Cases.accept_case_proposal!(proposal, %{}, actor: poc)
    end

    test "a maintainer accepts a proposal that sets no repository URL", %{
      poc: poc,
      maintainer: maintainer,
      case: case_record
    } do
      package = Fixtures.add_affected_package(poc, case_record)

      proposal =
        Cases.propose_affected_package_change!(
          %{case_id: case_record.id, target_id: package.id, field: :product, value: "acme_core"},
          actor: poc
        )

      assert %{state: :accepted} = Cases.accept_case_proposal!(proposal, %{}, actor: maintainer)
    end

    test "a maintainer adds a preset package but proposes any other", %{
      maintainer: maintainer,
      case: case_record
    } do
      assert {:ok, %AffectedPackage{}} =
               Cases.add_gleam_affected_package(%{case_id: case_record.id}, actor: maintainer)

      assert {:error, %Forbidden{}} =
               Cases.add_affected_package(
                 %{
                   case_id: case_record.id,
                   vendor: "acme",
                   product: "acme_lib",
                   repo_url: "https://github.com/acme/acme_lib"
                 },
                 actor: maintainer
               )
    end
  end

  test "an observer is refused before anything reaches GitHub", %{poc: poc, case: case_record} do
    observer = Fixtures.register_user("case_observer")
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: observer.id}, actor: poc)
    GitHubApi.stub(fn _conn -> flunk("GitHub was called") end)

    assert {:error, %Forbidden{}} =
             Cases.report_case_to_github(
               case_record,
               %{owner: "acme", repo: "acme_lib", description: "It breaks."},
               actor: observer
             )
  end

  test "a maintainer gives someone access and sets their role", %{
    maintainer: maintainer,
    case: case_record
  } do
    member = Fixtures.register_user("maintainer_added")

    assignment =
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: member.id},
        context: %{private: %{granting_case_access?: true}},
        actor: maintainer
      )

    assert %{role: :coordinator} =
             Cases.set_case_assignment_role!(assignment, :coordinator, actor: maintainer)
  end

  describe "closing" do
    setup %{poc: poc} do
      supporter = Fixtures.register_user("closing_supporter", :supporter)
      %{supporter: supporter}
    end

    test "an assigned supporter closes a case and its drafted ID returns to the pool", %{
      poc: poc,
      supporter: supporter,
      case: case_record
    } do
      record = Fixtures.reserved_cve_record("CVE-#{Date.utc_today().year}-11130")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: supporter)

      closed = Cases.close_case!(case_record, %{closed_reason: "duplicate"}, actor: supporter)

      assert %{state: :closed, cve_record_id: nil} = closed
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved
    end

    test "rejecting the ID at MITRE as the case closes stays a POC's", %{
      poc: poc,
      supporter: supporter,
      case: case_record
    } do
      Fixtures.reserved_cve_record("CVE-#{Date.utc_today().year}-11131")
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: supporter)

      assert {:error, %Forbidden{}} =
               Cases.close_case(case_record, %{reject_cve_id: true}, actor: supporter)
    end

    test "a maintainer may not close", %{maintainer: maintainer, case: case_record} do
      assert {:error, %Forbidden{}} =
               Cases.close_case(case_record, %{}, actor: maintainer)
    end
  end
end
