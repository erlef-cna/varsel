# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Changes.QueuePredisclosureSync do
  @moduledoc """
  Queues the selector sync of the case a package or channel belongs to, once
  the write committed, so a newly matching package shares the case without
  waiting for the hourly pass.
  """

  use Ash.Resource.Change

  alias Ash.Resource.Change

  @impl Change
  def change(changeset, _opts, _context) do
    Ash.Changeset.after_transaction(changeset, fn
      _changeset, {:ok, %{case_id: case_id}} = result ->
        AshOban.run_trigger(%Varsel.Cases.Case{id: case_id}, :sync_predisclosure_lists)
        result

      _changeset, result ->
        result
    end)
  end

  @impl Change
  def atomic(changeset, opts, context), do: {:ok, change(changeset, opts, context)}
end
