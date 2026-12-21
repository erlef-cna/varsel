# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseAssignmentRoleTest do
  use Varsel.DataCase, async: true

  alias Varsel.Accounts
  alias Varsel.Cases
  alias Varsel.Fixtures

  setup do
    poc = Fixtures.register_user("role_poc", :poc)
    %{poc: poc, case: Fixtures.open_case(poc)}
  end

  defp role_of(case_record, user, actor) do
    case_record
    |> Ash.load!(:assignments, actor: actor)
    |> Map.fetch!(:assignments)
    |> Enum.find_value(&(&1.user_id == user.id && &1.role))
  end

  test "a user without a CNA role is assigned as an observer by default", %{
    poc: poc,
    case: case_record
  } do
    user = Fixtures.register_user("role_member")
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)

    assert role_of(case_record, user, poc) == :observer
  end

  test "a supporter assigned as an observer becomes a coordinator", %{poc: poc, case: case_record} do
    supporter = Fixtures.register_user("role_supporter", :supporter)
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

    assert role_of(case_record, supporter, poc) == :coordinator
  end

  test "a supporter may be a case's maintainer", %{poc: poc, case: case_record} do
    supporter = Fixtures.register_user("role_maintaining_supporter", :supporter)

    Cases.assign_case_user!(
      %{case_id: case_record.id, user_id: supporter.id, role: :maintainer},
      actor: poc
    )

    assert role_of(case_record, supporter, poc) == :maintainer
  end

  test "the POC who opens a case is its coordinator", %{poc: poc, case: case_record} do
    assert role_of(case_record, poc, poc) == :coordinator
  end

  test "gaining a CNA role makes a user the coordinator of the cases they observe", %{
    poc: poc,
    case: case_record
  } do
    user = Fixtures.register_user("role_promoted")
    other = Fixtures.open_case(poc, %{title: "Maintained"})
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: user.id}, actor: poc)
    Cases.assign_case_user!(%{case_id: other.id, user_id: user.id, role: :maintainer}, actor: poc)

    Accounts.set_user_role!(user, :supporter, actor: poc)

    assert role_of(case_record, user, poc) == :coordinator
    assert role_of(other, user, poc) == :maintainer
  end

  test "losing a CNA role leaves the case roles as they are", %{poc: poc, case: case_record} do
    supporter = Fixtures.register_user("role_demoted", :supporter)
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: supporter.id}, actor: poc)

    Accounts.set_user_role!(supporter, nil, actor: poc)

    assert role_of(case_record, supporter, poc) == :coordinator
  end

  test "a split carries the case roles over", %{poc: poc, case: case_record} do
    user = Fixtures.register_user("role_split")

    Cases.assign_case_user!(
      %{case_id: case_record.id, user_id: user.id, role: :maintainer},
      actor: poc
    )

    triaged = Ash.Seed.update!(case_record, %{state: :triage})
    split = Cases.split_case!(triaged.id, %{title: "Second finding"}, actor: poc)

    assert role_of(split, user, poc) == :maintainer
  end
end
