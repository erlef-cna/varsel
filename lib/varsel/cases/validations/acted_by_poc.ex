# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Validations.ActedByPoc do
  @moduledoc """
  Passes when a POC user runs the action. It guards the `:poc_acted` emit,
  so it decides whether the signal goes out and never refuses a write.
  """

  use Ash.Resource.Validation

  alias Ash.Resource.Validation
  alias Varsel.Accounts.User

  @impl Validation
  def validate(_subject, _opts, %{actor: %User{role: :poc}}), do: :ok
  def validate(_subject, _opts, _context), do: {:error, message: "the actor is not a POC"}

  @impl Validation
  def atomic(subject, opts, context), do: validate(subject, opts, context)
end
