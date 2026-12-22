# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseAssignment.Changes.EnlistPocs do
  @moduledoc """
  Makes each POC who acted on a case its coordinator.

  A bulk write emits one signal per row, so a batch names the same POC and
  case many times. One upsert statement cannot touch a row twice, so the
  batch is reduced to distinct pairs first.
  """

  use Ash.Resource.Actions.Implementation

  alias Varsel.Cases

  @impl Ash.Resource.Actions.Implementation
  def run(input, _opts, context) do
    input.arguments.signals
    |> Enum.map(&%{case_id: &1.case_id, user_id: &1.user_id})
    |> Enum.uniq()
    |> Cases.enlist_case_poc(Ash.Context.to_opts(context) ++ [bulk_options: [return_errors?: true, stop_on_error?: true]])
    |> case do
      %Ash.BulkResult{status: :success} -> :ok
      %Ash.BulkResult{errors: errors} -> {:error, errors}
    end
  end
end
