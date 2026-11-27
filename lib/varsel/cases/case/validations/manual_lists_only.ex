# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Validations.ManualListsOnly do
  @moduledoc """
  The `list_ids` argument names manual lists only. A selector list takes its
  cases on its own.
  """

  use Ash.Resource.Validation

  alias Varsel.Predisclosure.PredisclosureList

  require Ash.Query

  @impl Ash.Resource.Validation
  def validate(changeset, _opts, context) do
    list_ids = Ash.Changeset.get_argument(changeset, :list_ids) || []

    PredisclosureList
    |> Ash.Query.filter(id in ^list_ids and kind != :manual)
    |> Ash.read(Ash.Context.to_opts(context))
    |> case do
      {:ok, []} ->
        :ok

      {:ok, lists} ->
        {:error,
         field: :list_ids,
         message: "names selector lists, which take cases on their own: %{names}",
         vars: [names: Enum.map_join(lists, ", ", & &1.name)]}

      # A caller who may not read the lists is refused by the action's policy.
      {:error, _forbidden} ->
        :ok
    end
  end
end
