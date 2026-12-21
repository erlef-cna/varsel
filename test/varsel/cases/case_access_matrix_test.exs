# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseAccessMatrixTest do
  @moduledoc false
  # Who may run which case action, for every kind of person a case can have.
  # A change to the access rules shows here as a change of this table.

  use Varsel.DataCase, async: true

  alias Varsel.Cases
  alias Varsel.Fixtures

  @people [:anonymous, :outsider, :observer, :maintainer, :other_supporter, :supporter, :poc]

  # The people each action admits.
  @matrix %{
    edit: [:supporter, :poc],
    refresh_derivation: [:supporter, :poc],
    request_review: [:supporter, :poc],
    reopen: [:supporter, :poc],
    assign_cve_id: [:supporter, :poc],
    grant_access: [:supporter, :poc],
    report_to_github: [:supporter, :poc],
    triage: [:supporter, :poc],
    accept: [:supporter, :poc],
    reject: [:supporter, :poc],
    close: [:poc],
    request_changes: [:poc],
    approve: [:poc],
    publish: [:poc],
    link_upstream_cve: [:poc],
    set_predisclosure_lists: [:poc],
    accept_proposal: [:supporter, :poc],
    decline_proposal: [:supporter, :poc],
    add_affected_package: [:supporter, :poc]
  }

  # The state each action is asked about in, so the state machine allows it.
  @states %{
    reopen: :published,
    triage: :submitted,
    accept: :triage,
    reject: :triage,
    request_changes: :review,
    approve: :review,
    publish: :approved
  }

  setup do
    poc = Fixtures.register_user("matrix_poc", :poc)
    supporter = Fixtures.register_user("matrix_supporter", :supporter)

    people = %{
      anonymous: nil,
      outsider: Fixtures.register_user("matrix_outsider"),
      observer: Fixtures.register_user("matrix_observer"),
      maintainer: Fixtures.register_user("matrix_maintainer"),
      other_supporter: Fixtures.register_user("matrix_other_supporter", :supporter),
      supporter: supporter,
      poc: poc
    }

    %{people: people}
  end

  defp case_in(state, people) do
    case_record = Fixtures.open_case(people.poc)

    for {person, role} <- [observer: :observer, maintainer: :maintainer, supporter: :observer] do
      Cases.assign_case_user!(
        %{case_id: case_record.id, user_id: people[person].id, role: role},
        actor: people.poc
      )
    end

    if state == :draft, do: case_record, else: Ash.Seed.update!(case_record, %{state: state})
  end

  defp may?(:accept_proposal, person, people) do
    proposal = proposal_on(case_in(:draft, people), people)
    Ash.can?({proposal, :accept, %{}}, people[person])
  end

  defp may?(:decline_proposal, person, people) do
    proposal = proposal_on(case_in(:draft, people), people)
    Ash.can?({proposal, :decline, %{}}, people[person])
  end

  defp may?(:add_affected_package, person, people) do
    case_record = case_in(:draft, people)

    match?(
      {:ok, _package},
      Cases.add_affected_package(
        %{case_id: case_record.id, vendor: "acme", product: "acme_lib"},
        actor: people[person]
      )
    )
  end

  defp may?(action, person, people) do
    case_record = case_in(Map.get(@states, action, :draft), people)
    Ash.can?({case_record, action, %{}}, people[person])
  end

  defp proposal_on(case_record, people) do
    Cases.propose_title!(%{case_id: case_record.id, value: "Better"}, actor: people.observer)
  end

  test "each action admits exactly the people the matrix names", %{people: people} do
    actual =
      Map.new(@matrix, fn {action, _admitted} ->
        {action, Enum.filter(@people, &may?(action, &1, people))}
      end)

    assert actual == @matrix
  end
end
