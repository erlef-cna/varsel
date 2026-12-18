# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Calculations.Url do
  @moduledoc """
  The absolute URL of the case page, for callers outside the web UI that need
  a link to the case.
  """

  use Ash.Resource.Calculation
  use VarselWeb, :verified_routes

  alias Ash.Resource.Calculation

  @impl Calculation
  def load(_query, _opts, _context), do: [:id]

  @impl Calculation
  def calculate(records, _opts, _context), do: Enum.map(records, &url(~p"/cases/#{&1.id}"))
end
