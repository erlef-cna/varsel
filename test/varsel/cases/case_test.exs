# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Changes.StaleRecord
  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Cases
  alias Varsel.CVE.CveRecord
  alias Varsel.Fixtures

  setup do
    %{
      poc: Fixtures.register_user("case_poc", :poc),
      supporter: Fixtures.register_user("case_supporter", :supporter),
      collaborator: Fixtures.register_user("case_collaborator")
    }
  end

  describe ":open" do
    test "a POC opens a draft case", %{poc: poc} do
      case_record = Cases.open_case!(%{title: "SSH bug", description_md: "Bad."}, actor: poc)

      assert case_record.state == :draft
      assert case_record.title == "SSH bug"
      assert case_record.discovery == :unknown
      assert case_record.tlp.label == :red
      assert case_record.tlp.caveat == nil
    end

    test "a supporter opens a case too", %{supporter: supporter} do
      case_record = Cases.open_case!(%{title: "Supporter case"}, actor: supporter)

      assert case_record.state == :draft
    end

    test "a user with no role cannot open cases", %{collaborator: collaborator} do
      assert {:error, %Forbidden{}} =
               Cases.open_case(%{title: "nope"}, actor: collaborator)
    end

    test "whoever opens the case is assigned to it", %{poc: poc} do
      case_record = Cases.open_case!(%{title: "SSH bug"}, actor: poc)

      assert [assignment] = Ash.load!(case_record, [:assignments], actor: poc).assignments
      assert assignment.user_id == poc.id
    end

    test "an invalid CVSS vector is rejected", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      assert {:error, error} =
               Cases.add_case_metric(%{case_id: case_record.id, cvss_v4: "CVSS:4.0/bogus"},
                 actor: poc
               )

      assert Exception.message(error) =~ "cvss"
    end

    test "a case scores each scenario once", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"

      assert %{scenario: "GENERAL"} =
               Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: vector}, actor: poc)

      assert {:error, %Invalid{}} =
               Cases.add_case_metric(%{case_id: case_record.id, cvss_v4: vector}, actor: poc)
    end

    test "a scenario is at most 4096 characters", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N"
      params = %{case_id: case_record.id, cvss_v4: vector, scenario: String.duplicate("a", 4097)}

      assert {:error, %Invalid{}} = Cases.add_case_metric(params, actor: poc)
    end
  end

  describe "read scoping" do
    test "POCs see every case, supporters only assigned ones", %{poc: poc, supporter: supporter} do
      assigned = Fixtures.open_case(poc, %{title: "assigned"})
      _other = Fixtures.open_case(poc, %{title: "other"})

      Cases.assign_case_user!(%{case_id: assigned.id, user_id: supporter.id}, actor: poc)

      assert length(Cases.list_cases!(actor: poc)) == 2
      assert [%{title: "assigned"}] = Cases.list_cases!(actor: supporter)
    end

    test "a user with no role sees only what they are assigned to", %{
      poc: poc,
      collaborator: collaborator
    } do
      assigned = Fixtures.open_case(poc, %{title: "assigned"})
      _other = Fixtures.open_case(poc, %{title: "other"})

      assert [] = Cases.list_cases!(actor: collaborator)

      Cases.assign_case_user!(%{case_id: assigned.id, user_id: collaborator.id}, actor: poc)

      assert [%{title: "assigned"}] = Cases.list_cases!(actor: collaborator)
    end
  end

  describe "access calculations" do
    @access [
      :can_read,
      :can_comment,
      :can_propose,
      :can_edit_content,
      :can_decide_proposals,
      :can_manage_advisory,
      :can_push_advisory,
      :can_refresh_advisory,
      :can_manage_people,
      :can_progress,
      :can_take_cve_id,
      :can_close,
      :can_triage
    ]

    defp access(case_record, actor) do
      args = %{actor_id: actor && actor.id, actor_role: actor && actor.role}

      case_record
      |> Ash.load!(Enum.map(@access, &{&1, args}), authorize?: false)
      |> Map.take(@access)
    end

    test "each calculation answers for each kind of user", %{
      poc: poc,
      supporter: supporter,
      collaborator: collaborator
    } do
      case_record = Fixtures.open_case(poc)
      other_supporter = Fixtures.register_user("calc_other_supporter", :supporter)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: collaborator.id}, actor: poc)

      everything = Map.new(@access, &{&1, true})
      nothing = Map.new(@access, &{&1, false})

      assert access(case_record, poc) == everything
      assert access(case_record, supporter) == everything

      member = %{
        nothing
        | can_read: true,
          can_comment: true,
          can_propose: true,
          can_refresh_advisory: true
      }

      assert access(case_record, collaborator) == member

      # A maintainer or coordinator works the case without a CNA role, short
      # of triage, closing and the CVE ID.
      for role <- [:maintainer, :coordinator] do
        user = Fixtures.register_user("calc_#{role}")

        Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id, role: role},
          actor: poc
        )

        assert access(case_record, user) == %{
                 everything
                 | can_take_cve_id: false,
                   can_close: false,
                   can_triage: false
               }
      end

      assert access(case_record, other_supporter) == nothing
      assert access(case_record, nil) == nothing
    end

    test "content_editable follows the freeze", %{poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      approved = poc |> Fixtures.open_case() |> Ash.Seed.update!(%{state: :approved})
      published = poc |> Fixtures.open_case() |> Ash.Seed.update!(%{state: :published})

      editable = fn record, actor ->
        record
        |> Ash.load!([content_editable: %{actor_role: actor.role}], authorize?: false)
        |> Map.fetch!(:content_editable)
      end

      assert editable.(case_record, supporter)
      assert editable.(approved, poc)
      refute editable.(approved, supporter)
      refute editable.(published, poc)
    end
  end

  describe "what each role may do to a case it is assigned to" do
    setup %{poc: poc, supporter: supporter, collaborator: collaborator} do
      case_record = Fixtures.open_case(poc)

      for user <- [supporter, collaborator] do
        Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)
      end

      %{case_record: case_record}
    end

    test "an assigned supporter edits content", %{supporter: supporter, case_record: case_record} do
      assert %{description_md: "Edited."} =
               Cases.edit_case!(case_record, %{description_md: "Edited."}, actor: supporter)
    end

    test "an assigned user with no role may not edit", %{
      collaborator: collaborator,
      case_record: case_record
    } do
      assert {:error, %Forbidden{}} =
               Cases.edit_case(case_record, %{description_md: "Nope."}, actor: collaborator)
    end

    # Writing a child row is editing the case by another route, and an affected
    # package carries `repo_url`, which drives server-side git egress.
    test "nor write the case's facts", %{collaborator: collaborator, case_record: case_record} do
      assert {:error, %Forbidden{}} =
               Cases.add_affected_package(
                 %{
                   case_id: case_record.id,
                   vendor: "acme",
                   product: "acme_lib",
                   repo_url: "https://github.com/acme/acme_lib"
                 },
                 actor: collaborator
               )
    end

    test "but reads, comments and proposes", %{
      collaborator: collaborator,
      case_record: case_record
    } do
      assert {:ok, _} = Cases.get_case(case_record.id, actor: collaborator)

      assert {:ok, _} =
               Cases.post_case_comment(%{case_id: case_record.id, body: "?"}, actor: collaborator)

      assert {:ok, _} =
               Cases.propose_title(%{case_id: case_record.id, value: "Better"},
                 actor: collaborator
               )
    end

    test "an assigned supporter writes the case's facts", %{
      supporter: supporter,
      case_record: case_record
    } do
      assert {:ok, _} =
               Cases.add_affected_package(
                 %{case_id: case_record.id, vendor: "acme", product: "acme_lib"},
                 actor: supporter
               )
    end

    test "neither may approve or publish", %{
      supporter: supporter,
      collaborator: collaborator,
      case_record: case_record
    } do
      reviewed = Cases.request_case_review!(case_record, actor: supporter)

      for actor <- [supporter, collaborator] do
        assert {:error, %Forbidden{}} = Cases.approve_case(reviewed, actor: actor)
      end
    end

    test "an assigned supporter takes the next free CVE ID", %{
      supporter: supporter,
      case_record: case_record
    } do
      Fixtures.reserved_cve_record("CVE-2026-40001")

      assigned = Cases.assign_case_cve_id!(case_record, %{}, actor: supporter)

      assert Ash.load!(assigned, :cve_id, actor: supporter).cve_id == "CVE-2026-40001"
    end

    test "but may not name the ID they take", %{
      poc: poc,
      supporter: supporter,
      case_record: case_record
    } do
      reserved = Fixtures.reserved_cve_record("CVE-2026-40002")

      assert {:error, %Forbidden{}} =
               Cases.assign_case_cve_id(case_record, %{cve_record_id: reserved.id}, actor: supporter)

      # Refused outright rather than quietly given a different ID, and the
      # record they named stays in the pool.
      assert Varsel.CVE.get_cve_record!(reserved.id, actor: poc).state == :reserved
      assert is_nil(Ash.reload!(case_record, actor: poc).cve_record_id)
    end

    test "a POC may name it", %{poc: poc, case_record: case_record} do
      reserved = Fixtures.reserved_cve_record("CVE-2026-40003")

      assigned =
        Cases.assign_case_cve_id!(case_record, %{cve_record_id: reserved.id}, actor: poc)

      assert Ash.load!(assigned, :cve_id, actor: poc).cve_id == "CVE-2026-40003"
    end
  end

  describe ":edit / content freeze" do
    test "content is editable in draft and review", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      case_record = Cases.edit_case!(case_record, %{description_md: "In draft."}, actor: poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.edit_case!(case_record, %{description_md: "In review."}, actor: poc)

      assert case_record.description_md == "In review."
    end

    test "rejects markdown content over the length cap", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      oversized = String.duplicate("x", 60_000)

      assert {:error, error} =
               Cases.edit_case(case_record, %{description_md: oversized}, actor: poc)

      assert Exception.message(error) =~ "length must be less than or equal to"
    end

    test "a POC edits an approved case", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)

      case_record = Cases.edit_case!(case_record, %{title: "late detail"}, actor: poc)

      assert case_record.title == "late detail"
      assert case_record.state == :approved
    end

    test "an assigned supporter cannot edit an approved case", %{poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)

      assert {:error, %Forbidden{}} =
               Cases.edit_case(case_record, %{title: "nope"}, actor: supporter)
    end

    # The POC window opens at :approved and closes again at :publishing, where
    # the record is MITRE's. Reaching :publishing for real needs an assigned
    # CVE ID and a MITRE stub, so the boundary is asked of the policy directly.
    test "the POC window does not extend past approved", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)

      refute Cases.can_edit_case?(poc, %{case_record | state: :publishing}, %{})
      refute Cases.can_edit_case?(poc, %{case_record | state: :published}, %{})
      refute Cases.can_edit_case?(poc, %{case_record | state: :closed}, %{})
      assert Cases.can_edit_case?(poc, case_record, %{})
    end

    test "a stale snapshot cannot edit a case approved in the meantime", %{
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      in_review = Cases.request_case_review!(case_record, actor: poc)
      Cases.approve_case!(in_review, actor: poc)

      assert {:error, %Forbidden{}} =
               Cases.edit_case(in_review, %{title: "changed after approval"}, actor: supporter)

      reloaded = Cases.get_case!(case_record.id, actor: poc)
      assert reloaded.state == :approved
      refute reloaded.title == "changed after approval"
    end

    test "a POC's stale snapshot of an approved case is rejected by the lock", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      in_review = Cases.request_case_review!(case_record, actor: poc)
      Cases.approve_case!(in_review, actor: poc)

      assert {:error, %Invalid{errors: [%StaleRecord{}]}} =
               Cases.edit_case(in_review, %{title: "changed after approval"}, actor: poc)
    end

    test "a stale snapshot is rejected even when the case is still editable", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      in_review = Cases.request_case_review!(case_record, actor: poc)
      Cases.request_case_changes!(in_review, actor: poc)

      assert {:error, %Invalid{errors: [%StaleRecord{}]}} =
               Cases.edit_case(in_review, %{title: "changed after moving back"}, actor: poc)
    end

    test "an assigned supporter can edit; an unassigned one cannot", %{
      poc: poc,
      supporter: supporter
    } do
      case_record = Fixtures.open_case(poc)

      assert {:error, %Forbidden{}} =
               Cases.edit_case(case_record, %{title: "nope"}, actor: supporter)

      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

      assert %{title: "yes"} = Cases.edit_case!(case_record, %{title: "yes"}, actor: supporter)
    end

    test "child rows follow the same freeze", %{poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      package = Fixtures.add_affected_package(poc, case_record)

      case_record = Cases.request_case_review!(case_record, actor: poc)
      _case_record = Cases.approve_case!(case_record, actor: poc)

      assert {:error, %Forbidden{}} =
               Cases.edit_affected_package(package, %{vendor: "nope"}, actor: supporter)

      assert {:error, %Forbidden{}} =
               Cases.add_case_reference(
                 %{case_id: case_record.id, url: "https://example.com/advisory"},
                 actor: supporter
               )
    end

    test "a POC edits child rows on an approved case", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      case_record = Cases.request_case_review!(case_record, actor: poc)
      _case_record = Cases.approve_case!(case_record, actor: poc)

      assert %{vendor: "corrected"} =
               Cases.edit_affected_package!(package, %{vendor: "corrected"}, actor: poc)

      assert {:ok, _reference} =
               Cases.add_case_reference(
                 %{case_id: case_record.id, url: "https://example.com/advisory"},
                 actor: poc
               )
    end
  end

  describe "lifecycle transitions" do
    test "a stale snapshot cannot re-run a transition", %{poc: poc} do
      in_draft = Fixtures.open_case(poc)
      Cases.request_case_review!(in_draft, actor: poc)

      assert {:error, %Invalid{errors: [%StaleRecord{}]}} =
               Cases.request_case_review(in_draft, actor: poc)
    end

    test "request_changes and reopen return to draft", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.request_case_changes!(case_record, actor: poc)
      assert case_record.state == :draft

      case_record = Cases.request_case_review!(case_record, actor: poc)
      case_record = Cases.approve_case!(case_record, actor: poc)
      case_record = Cases.reopen_case!(case_record, actor: poc)
      assert case_record.state == :draft
    end

    test "a supporter cannot approve", %{poc: poc, supporter: supporter} do
      case_record = Fixtures.open_case(poc)
      Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)
      case_record = Cases.request_case_review!(case_record, actor: supporter)

      assert {:error, %Forbidden{}} = Cases.approve_case(case_record, actor: supporter)
    end
  end

  describe ":assign_cve_id" do
    test "assigns the lowest free reserved ID of the current year", %{poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11111")
      Fixtures.reserved_cve_record("CVE-#{year}-9999")

      case_record = Fixtures.open_case(poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: poc)

      case_record = Ash.load!(case_record, :cve_id, authorize?: false)
      assert case_record.cve_id == "CVE-#{year}-9999"
      assert %DateTime{} = case_record.cve_assigned_at

      cve_record = Ash.get!(CveRecord, case_record.cve_record_id, authorize?: false)
      assert cve_record.state == :draft
    end

    test "enqueues a pool top-up", %{supporter: supporter} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11120")

      case_record = Fixtures.open_case(supporter)
      Cases.assign_case_cve_id!(case_record, %{}, actor: supporter)

      assert_enqueued(worker: AshOban.Signals.Worker, args: %{"listener" => "top_up_pool"})
    end

    test "refuses a second assignment", %{poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11112")
      Fixtures.reserved_cve_record("CVE-#{year}-11113")

      case_record = Fixtures.open_case(poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: poc)

      assert {:error, error} = Cases.assign_case_cve_id(case_record, %{}, actor: poc)
      assert Exception.message(error) =~ "already has a CVE ID"
    end

    test "errors when the pool is empty", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      assert {:error, error} = Cases.assign_case_cve_id(case_record, %{}, actor: poc)
      assert Exception.message(error) =~ "no reserved CVE IDs"
    end

    test "a stale snapshot cannot assign twice, and the failed pick rolls back", %{poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11114")
      record_b = Fixtures.reserved_cve_record("CVE-#{year}-11115")

      stale_case = Fixtures.open_case(poc)
      Cases.assign_case_cve_id!(stale_case, %{}, actor: poc)

      assert {:error, %Invalid{errors: errors}} =
               Cases.assign_case_cve_id(stale_case, %{}, actor: poc)

      assert Enum.any?(errors, &match?(%StaleRecord{}, &1))

      # The before_action had already taken record B out of the pool; the
      # failed case update must roll that reservation transition back with it.
      assert Ash.get!(CveRecord, record_b.id, authorize?: false).state == :reserved
    end

    test "refuses a record another case already took", %{poc: poc} do
      year = Date.utc_today().year
      record = Fixtures.reserved_cve_record("CVE-#{year}-11116")

      case1 = Fixtures.open_case(poc)
      Cases.assign_case_cve_id!(case1, %{cve_record_id: record.id}, actor: poc)

      case2 = Fixtures.open_case(poc)

      assert {:error, error} =
               Cases.assign_case_cve_id(case2, %{cve_record_id: record.id}, actor: poc)

      assert Exception.message(error) =~ "CVE record is draft, not reserved"
      assert Ash.get!(Cases.Case, case2.id, authorize?: false).cve_record_id == nil
    end

    test "never auto-picks a withheld ID", %{poc: poc} do
      year = Date.utc_today().year
      withheld = Fixtures.reserved_cve_record("CVE-#{year}-11119")

      Ash.update!(withheld, %{withhold_reason: "held by the old system"},
        action: :withhold,
        authorize?: false
      )

      free = Fixtures.reserved_cve_record("CVE-#{year}-11120")

      case_record = Fixtures.open_case(poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: poc)

      # The withheld ID sorts lower, so it would have won the pick if the
      # pool query offered it at all.
      assert case_record.cve_record_id == free.id
      assert Ash.get!(CveRecord, withheld.id, authorize?: false).state == :withheld
    end

    test "assigns a withheld ID when it is named explicitly", %{poc: poc} do
      year = Date.utc_today().year
      record = Fixtures.reserved_cve_record("CVE-#{year}-11121")

      Ash.update!(record, %{withhold_reason: "held by the old system"},
        action: :withhold,
        authorize?: false
      )

      case_record = Fixtures.open_case(poc)

      case_record =
        Cases.assign_case_cve_id!(case_record, %{cve_record_id: record.id}, actor: poc)

      assert case_record.cve_record_id == record.id
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :draft
    end

    test "two cases assigned in sequence get different IDs", %{poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11117")
      Fixtures.reserved_cve_record("CVE-#{year}-11118")

      case1 = Fixtures.open_case(poc)
      case1 = Cases.assign_case_cve_id!(case1, %{}, actor: poc)

      case2 = Fixtures.open_case(poc)
      case2 = Cases.assign_case_cve_id!(case2, %{}, actor: poc)

      assert case1.cve_record_id != case2.cve_record_id
    end
  end

  describe "cvss_score / severity_bucket calculations" do
    @vector "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N"

    test "reads the score and bucket off the GENERAL scenario", %{poc: poc} do
      case_record = Fixtures.open_case(poc)
      Cases.add_case_metric!(%{case_id: case_record.id, cvss_v4: @vector}, actor: poc)

      Cases.add_case_metric!(
        %{
          case_id: case_record.id,
          scenario: "Built without stack protection",
          cvss_v4: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H"
        },
        actor: poc
      )

      case_record = Ash.load!(case_record, [:cvss_score, :severity_bucket], authorize?: false)

      assert case_record.cvss_score == 8.7
      assert case_record.severity_bucket == :high
    end

    test "sorts by the GENERAL score in the database", %{poc: poc} do
      low = Fixtures.open_case(poc)
      high = Fixtures.open_case(poc)
      Cases.add_case_metric!(%{case_id: high.id, cvss_v4: @vector}, actor: poc)

      Cases.add_case_metric!(
        %{
          case_id: low.id,
          cvss_v4: "CVSS:4.0/AV:L/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        },
        actor: poc
      )

      ids = [low.id, high.id]

      assert [high.id, low.id] ==
               [query: [filter: [id: [in: ids]], sort: [cvss_score: :desc]], actor: poc]
               |> Cases.list_cases!()
               |> Enum.map(& &1.id)
    end

    test "both calculations are nil when the case has no GENERAL scenario", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      Cases.add_case_metric!(
        %{case_id: case_record.id, scenario: "Local attacker", cvss_v4: @vector},
        actor: poc
      )

      case_record = Ash.load!(case_record, [:cvss_score, :severity_bucket], authorize?: false)

      assert case_record.cvss_score == nil
      assert case_record.severity_bucket == nil
    end
  end

  describe ":close" do
    test "closes a case without a CVE ID", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      case_record =
        Cases.close_case!(case_record, %{closed_reason: "not a vulnerability"}, actor: poc)

      assert case_record.state == :closed
      assert case_record.closed_reason == "not a vulnerability"
    end

    test "closing returns a drafted CVE ID to the pool", %{poc: poc} do
      year = Date.utc_today().year
      record = Fixtures.reserved_cve_record("CVE-#{year}-11120")

      case_record = Fixtures.open_case(poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: poc)
      assert case_record.cve_record_id == record.id

      closed = Cases.close_case!(case_record, %{}, actor: poc)

      assert closed.state == :closed
      assert closed.cve_record_id == nil
      assert closed.cve_assigned_at == nil
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :reserved
    end

    test "closing keeps a published record linked", %{poc: poc} do
      year = Date.utc_today().year
      record = Fixtures.published_cve_record("CVE-#{year}-11122", "Legacy record")
      case_record = Cases.adopt_cve_record!(%{cve_record_id: record.id}, actor: poc)

      closed = Cases.close_case!(case_record, %{}, actor: poc)

      assert closed.cve_record_id == record.id
      assert Ash.get!(CveRecord, record.id, authorize?: false).state == :published
    end

    test "reject_cve_id burns the ID at MITRE", %{poc: poc} do
      year = Date.utc_today().year
      Fixtures.reserved_cve_record("CVE-#{year}-11121")

      Req.Test.stub(Varsel.CVE.MitreCveApi, fn conn ->
        Req.Test.json(conn, %{"message" => "CVE ID rejected"})
      end)

      case_record = Fixtures.open_case(poc)
      case_record = Cases.assign_case_cve_id!(case_record, %{}, actor: poc)

      case_record =
        Cases.close_case!(case_record, %{reject_cve_id: true, closed_reason: "duplicate"}, actor: poc)

      assert case_record.state == :closed
      assert %DateTime{} = case_record.cve_assigned_at
      assert Ash.get!(CveRecord, case_record.cve_record_id, authorize?: false).state == :rejected
    end

    test "sweeps open proposals", %{poc: poc} do
      case_record = Fixtures.open_case(poc)

      proposal =
        Cases.propose_title!(%{case_id: case_record.id, value: "Better title"}, actor: poc)

      Cases.close_case!(case_record, %{}, actor: poc)

      proposal = Ash.get!(Cases.Proposal, proposal.id, authorize?: false)
      assert proposal.state == :superseded
      assert proposal.resolution_note =~ "closed"
    end
  end
end
