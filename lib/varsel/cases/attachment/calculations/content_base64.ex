# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.Calculations.ContentBase64 do
  @moduledoc """
  An attachment's bytes in base64, for the API surfaces that carry no raw bytes.
  """

  use Ash.Resource.Calculation

  alias Ash.Resource.Calculation

  @impl Calculation
  def load(_query, _opts, _context), do: [:data]

  @impl Calculation
  def calculate(records, _opts, _context), do: Enum.map(records, &(&1.data && Base.encode64(&1.data)))
end
