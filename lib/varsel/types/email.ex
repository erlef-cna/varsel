# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Types.Email do
  @moduledoc """
  An email address, as a case-insensitive string of at most 254 characters.

  The check is basic on purpose: the value holds an `@` and no whitespace,
  line break or control character. It keeps a value that cannot be an
  address out of a mail header. It does not decide whether the address
  exists.
  """

  use Ash.Type.NewType, subtype_of: :ci_string, constraints: [max_length: 254]

  @impl Ash.Type
  def apply_constraints(nil, _constraints), do: {:ok, nil}

  def apply_constraints(value, _constraints) do
    address = to_string(value)

    if String.contains?(address, "@") and not String.match?(address, ~r/[\s\p{Cc}]/u) do
      {:ok, value}
    else
      {:error, message: "is not a valid email address"}
    end
  end
end
