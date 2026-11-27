# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.PredisclosureList.Changes.ScheduleCaseSync do
  @moduledoc """
  Runs the selector sync over every open case once a selector list is written,
  so new patterns reach the cases they match without waiting for the hourly
  pass.
  """

  use Ash.Resource.Change

  @impl Ash.Resource.Change
  def change(changeset, _opts, _context) do
    Ash.Changeset.after_transaction(changeset, fn
      _changeset, {:ok, %{kind: :selector}} = result ->
        AshOban.schedule(Varsel.Cases.Case, :sync_predisclosure_lists)
        result

      _changeset, result ->
        result
    end)
  end
end
