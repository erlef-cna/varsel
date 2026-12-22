# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.PocEnlistmentTest do
  use Varsel.DataCase, async: true

  alias Varsel.Cases
  alias Varsel.Cases.CaseAssignment
  alias Varsel.Fixtures

  setup do
    opener = Fixtures.register_user("enlist_opener", :poc)
    poc = Fixtures.register_user("enlist_poc", :poc)
    %{opener: opener, poc: poc, case: Fixtures.open_case(opener)}
  end

  defp role_of(case_record, user) do
    CaseAssignment
    |> Ash.read!(authorize?: false)
    |> Enum.find_value(&(&1.case_id == case_record.id and &1.user_id == user.id and &1.role))
  end

  test "a POC who edits a case becomes its coordinator", %{poc: poc, case: case_record} do
    assert role_of(case_record, poc) == nil

    Cases.edit_case!(case_record, %{title: "Edited by a POC"}, actor: poc)

    assert role_of(case_record, poc) == :coordinator
  end

  test "a comment enlists a POC, a reaction does not", %{
    opener: opener,
    poc: poc,
    case: case_record
  } do
    comment =
      Cases.post_case_comment!(%{case_id: case_record.id, body: "Opener's note."}, actor: opener)

    Cases.react_to_case_comment!(%{comment_id: comment.id, emoji: :rocket}, actor: poc)

    assert role_of(case_record, poc) == nil

    Cases.post_case_comment!(%{case_id: case_record.id, body: "Looking."}, actor: poc)

    assert role_of(case_record, poc) == :coordinator
  end

  test "a POC keeps the case role they hold", %{opener: opener, poc: poc, case: case_record} do
    Cases.assign_case_user!(%{case_id: case_record.id, user_id: poc.id, role: :maintainer},
      actor: opener
    )

    Cases.edit_case!(case_record, %{title: "Edited by a maintainer POC"}, actor: poc)

    assert role_of(case_record, poc) == :maintainer
  end

  test "a POC who left is enlisted again when they act", %{poc: poc, case: case_record} do
    Cases.edit_case!(case_record, %{title: "First edit"}, actor: poc)

    CaseAssignment
    |> Ash.read!(authorize?: false)
    |> Enum.find(&(&1.case_id == case_record.id and &1.user_id == poc.id))
    |> Cases.unassign_case_user!(actor: poc)

    assert role_of(case_record, poc) == nil

    case_record = Cases.get_case!(case_record.id, actor: poc)
    Cases.edit_case!(case_record, %{title: "Second edit"}, actor: poc)

    assert role_of(case_record, poc) == :coordinator
  end
end
