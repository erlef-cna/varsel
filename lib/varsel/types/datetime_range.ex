# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Types.DatetimeRange do
  @moduledoc """
  A UTC time range with both bounds set. It holds its lower bound and not its
  upper bound. PostgreSQL stores it as a `tstzrange`.
  """

  # TODO: Replace this type with `Ash.Type.Range` and these constraints once
  # Ash.Type.Range embeds itself (https://github.com/ash-project/ash/pull/3231).
  # Paper-trail versions store the embedded form. It is the same as in that pull
  # request, so stored versions stay readable. ash_postgres maps only
  # `Ash.Type.Range` itself to a PostgreSQL range, so this type maps itself.

  @behaviour AshGraphql.Type

  use Ash.Type.NewType,
    subtype_of: Ash.Type.Range,
    constraints: [
      inner_type: :utc_datetime,
      lower: [required?: true, inclusive?: true],
      upper: [required?: true, inclusive?: false]
    ]

  @impl Ash.Type
  def storage_type(_constraints), do: :tstzrange

  @impl Ash.Type
  def dump_to_native(nil, _constraints), do: {:ok, nil}

  def dump_to_native(%Ash.Range{lower: lower, upper: upper}, _constraints) do
    {:ok, %Postgrex.Range{lower: lower, upper: upper, lower_inclusive: true, upper_inclusive: false}}
  end

  def dump_to_native(_value, _constraints), do: :error

  @impl Ash.Type
  def cast_stored(%Postgrex.Range{} = range, constraints) do
    super(%{lower: range.lower, upper: range.upper, bounds: bounds(range)}, constraints)
  end

  def cast_stored(value, constraints), do: super(value, constraints)

  @impl Ash.Type
  def dump_to_embedded(nil, _constraints), do: {:ok, nil}

  def dump_to_embedded(%Ash.Range{lower: lower, upper: upper, bounds: bounds}, _constraints) do
    {:ok,
     %{
       "lower" => DateTime.to_iso8601(lower),
       "upper" => DateTime.to_iso8601(upper),
       "bounds" => Atom.to_string(bounds)
     }}
  end

  @impl Ash.Type
  def cast_from_embedded(value, constraints), do: cast_input(value, constraints)

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :datetime_range

  defp bounds(%Postgrex.Range{lower_inclusive: true, upper_inclusive: false}), do: :"[)"
  defp bounds(%Postgrex.Range{lower_inclusive: true, upper_inclusive: true}), do: :"[]"
  defp bounds(%Postgrex.Range{lower_inclusive: false, upper_inclusive: false}), do: :"()"
  defp bounds(%Postgrex.Range{lower_inclusive: false, upper_inclusive: true}), do: :"(]"
end
