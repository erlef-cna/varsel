# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseAssignment.Changes.CoordinatorForStaff do
  @moduledoc """
  Makes a POC or supporter assigned as an observer the case's coordinator.
  A maintainer stays a maintainer.
  """

  use Ash.Resource.Change

  alias Ash.Changeset
  alias Varsel.Accounts

  @impl Ash.Resource.Change
  def change(changeset, _opts, _context) do
    Changeset.before_action(changeset, fn changeset ->
      with :observer <- Changeset.get_attribute(changeset, :role),
           user_id when is_binary(user_id) <- Changeset.get_attribute(changeset, :user_id),
           {:ok, %{role: role}} when role in [:poc, :supporter] <-
             Accounts.get_user_by_id(user_id, actor: Varsel.Service.case_roles()) do
        Changeset.force_change_attribute(changeset, :role, :coordinator)
      else
        _not_staff -> changeset
      end
    end)
  end
end
