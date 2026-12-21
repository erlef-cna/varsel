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

  @people [
    :anonymous,
    :outsider,
    :observer,
    :maintainer,
    :coordinator,
    :other_supporter,
    :supporter,
    :poc
  ]

  @case_workers [:maintainer, :coordinator, :supporter, :poc]

  # The people each action admits.
  @matrix %{
    edit: @case_workers,
    refresh_derivation: @case_workers,
    request_review: @case_workers,
    reopen: @case_workers,
    grant_access: @case_workers,
    report_to_github: @case_workers,
    accept_proposal: @case_workers,
    decline_proposal: @case_workers,
    accept_repo_url_proposal: [:supporter, :poc],
    add_affected_package: [:supporter, :poc],
    add_preset_package: @case_workers,
    edit_package: @case_workers,
    edit_repo_url: [:supporter, :poc],
    assign_cve_id: [:supporter, :poc],
    triage: [:supporter, :poc],
    accept: [:supporter, :poc],
    reject: [:supporter, :poc],
    close: [:supporter, :poc],
    request_changes: [:poc],
    approve: [:poc],
    publish: [:poc],
    link_upstream_cve: [:poc],
    set_predisclosure_lists: [:poc]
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
      coordinator: Fixtures.register_user("matrix_coordinator"),
      other_supporter: Fixtures.register_user("matrix_other_supporter", :supporter),
      supporter: supporter,
      poc: poc
    }

    %{people: people}
  end

  defp case_in(state, people) do
    case_record = Fixtures.open_case(people.poc)

    for {person, role} <- [
          observer: :observer,
          maintainer: :maintainer,
          coordinator: :coordinator,
          supporter: :observer
        ] do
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

  defp may?(:accept_repo_url_proposal, person, people) do
    case_record = case_in(:draft, people)
    package = Fixtures.add_affected_package(people.poc, case_record, %{repo_url: nil})

    proposal =
      Cases.propose_affected_package_change!(
        %{
          case_id: case_record.id,
          target_id: package.id,
          field: :repo_url,
          value: "https://github.com/acme/acme_lib"
        },
        actor: people.observer
      )

    Ash.can?({proposal, :accept, %{}}, people[person])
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

  defp may?(:add_preset_package, person, people) do
    case_record = case_in(:draft, people)

    match?(
      {:ok, _package},
      Cases.add_gleam_affected_package(%{case_id: case_record.id}, actor: people[person])
    )
  end

  defp may?(:edit_package, person, people) do
    case_record = case_in(:draft, people)
    package = Fixtures.add_affected_package(people.poc, case_record, %{repo_url: nil})
    Ash.can?({package, :edit, %{product: "acme_core"}}, people[person])
  end

  defp may?(:edit_repo_url, person, people) do
    case_record = case_in(:draft, people)
    package = Fixtures.add_affected_package(people.poc, case_record, %{repo_url: nil})
    Ash.can?({package, :edit, %{repo_url: "https://github.com/acme/acme_lib"}}, people[person])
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
