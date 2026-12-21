# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Checks.WorksCase do
  @moduledoc """
  Whether the case the action is on grants the actor what the policy asks,
  by the `calculation` of `Varsel.Cases.Case` it names.

  A strict check, so a policy refuses before the action's hooks run, some of
  which reach GitHub, the providers or a repository. The case is the subject
  for an action on `Varsel.Cases.Case`, and the subject's `case_id` for any
  other resource. A subject that names no case, such as an atomic bulk
  update or a probe, asks about any case, so a policy follows this check
  with the same calculation as a filter on the row.
  """

  use Ash.Policy.SimpleCheck

  alias Ash.Changeset
  alias Varsel.Cases

  @impl Ash.Policy.Check
  def describe(opts), do: "the case grants the actor #{opts[:calculation]}"

  @impl Ash.Policy.SimpleCheck
  def match?(nil, _context, _opts), do: false

  def match?(actor, %{subject: subject}, opts) do
    calculation = Keyword.fetch!(opts, :calculation)
    args = %{actor_id: Map.get(actor, :id), actor_role: Map.get(actor, :role)}

    case case_id(subject) do
      # A probe that names no case, such as the MCP tool list, asks whether
      # the actor holds this on any case.
      nil ->
        match?(
          {:ok, [_ | _]},
          Cases.list_cases(
            actor: actor,
            query: [filter: [{calculation, {args, true}}], limit: 1]
          )
        )

      case_id ->
        match?(
          {:ok, %{^calculation => true}},
          Cases.get_case(case_id, actor: actor, load: [{calculation, args}])
        )
    end
  end

  def match?(_actor, _context, _opts), do: false

  defp case_id(%Changeset{resource: Cases.Case, data: %{id: id}}), do: id

  # An atomic update carries no data, only the attributes it writes.
  defp case_id(%Changeset{attributes: %{case_id: case_id}}) when is_binary(case_id), do: case_id
  defp case_id(%Changeset{data: %{case_id: case_id}}) when is_binary(case_id), do: case_id
  defp case_id(_subject), do: nil
end
