# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Types.Map do
  @moduledoc """
  A map with a bound on its size.

  A map column has no length, so the bound is on the map as encoded JSON.
  Everything else is `Ash.Type.Map`: the storage type, the casting and the
  constraints.

  ## Constraints

    * `:max_encoded_size` — the largest map accepted, in bytes of encoded
      JSON. Omit for no bound.

        attribute :qualifiers, Varsel.Types.Map do
          constraints max_encoded_size: 16_384
        end
  """

  use Ash.Type.NewType, subtype_of: :map

  @impl Ash.Type
  def constraints do
    Keyword.put(Ash.Type.Map.constraints(), :max_encoded_size,
      type: :pos_integer,
      doc: "The largest map accepted, in bytes of encoded JSON."
    )
  end

  @impl Ash.Type
  def apply_constraints(nil, _constraints), do: {:ok, nil}

  def apply_constraints(value, constraints) do
    max_encoded_size = Keyword.get(constraints, :max_encoded_size)

    if is_integer(max_encoded_size) and Varsel.JSON.encoded_size(value) > max_encoded_size do
      {:error, message: "is too large (limit is %{max} bytes)", max: max_encoded_size}
    else
      {:ok, value}
    end
  end
end
