# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Credo.Check.UnboundedAttribute do
  @moduledoc false

  use AshCredo.CompiledCheck,
    base_priority: :high,
    category: :warning,
    tags: [:ash, :security],
    explanations: [
      check: """
      Every string column is `text` and a map column has no length, so a
      constraint on the attribute is the only bound on what a row stores.

      A stored attribute needs:

        * a string or case-insensitive string: `constraints max_length: n`
        * a map: the `Varsel.Types.Map` type with
          `constraints max_encoded_size: n`
        * a list: `max_length` for the number of items, and a bound on the
          items under `items:`

      A type that carries its own bound, such as `Varsel.Types.URI`, needs
      nothing.

      When something else bounds the value, put the reason on a comment line
      and disable the check on the next line, directly above the attribute:

          # Capped by `ReportJsonSize` on intake.
          # credo:disable-for-next-line Varsel.Credo.Check.UnboundedAttribute
          attribute :report_json, :map do

      ## Limitations

      The check reads the compiled resource and reports on the attributes
      written in the resource's own `attributes` block. It does not report an
      attribute that an extension adds, and it does not report a generated
      resource, because neither has a line to annotate. An attribute that is
      not writable is skipped.
      """
    ]

  alias Ash.DataLayer.Simple
  alias Ash.Resource.Info
  alias Ash.Type.NewType
  alias AshCredo.Cache
  alias AshCredo.Introspection
  alias AshCredo.Orchestration

  @strings [Ash.Type.String, Ash.Type.CiString]
  @unsized_maps [Ash.Type.Map, Ash.Type.Term, Ash.Type.Struct, Ash.Type.Keyword]
  @sized_maps [Varsel.Types.Map, Varsel.Types.JsonObjectList]

  @impl AshCredo.CompiledCheck
  def run_compiled(%SourceFile{} = source_file, params) do
    Orchestration.flat_map_named_resource(source_file, params, &resource_issues/3)
  end

  defp resource_issues(resource, context, issue_meta) do
    cond do
      not Code.ensure_loaded?(resource) ->
        Orchestration.unique_not_loadable_issues(resource, context, issue_meta, __MODULE__)

      stored?(resource) ->
        context.module_ast
        |> Introspection.find_dsl_sections(:attributes)
        |> Introspection.entities(:attribute)
        |> Enum.flat_map(&attribute_issues(&1, resource, issue_meta))

      true ->
        []
    end
  end

  # An embedded resource is stored when a stored resource holds it in an
  # attribute. One that only shapes an argument or a result is not.
  defp stored?(resource) do
    cond do
      not Info.resource?(resource) -> false
      Info.embedded?(resource) -> resource in stored_embedded()
      true -> Info.data_layer(resource) != Simple
    end
  end

  defp stored_embedded do
    Cache.memoize({__MODULE__, :stored_embedded}, fn ->
      Application.load(:varsel)

      :varsel
      |> Application.spec(:modules)
      |> List.wrap()
      |> Enum.filter(&with_data_layer?/1)
      |> Enum.reduce(MapSet.new(), &held_embedded/2)
    end)
  end

  defp with_data_layer?(module) do
    Code.ensure_loaded?(module) and Info.resource?(module) and not Info.embedded?(module) and
      Info.data_layer(module) != Simple
  end

  defp held_embedded(resource, seen) do
    resource
    |> Info.attributes()
    |> Enum.map(&item_type(&1.type))
    |> Enum.filter(&(Info.resource?(&1) and Info.embedded?(&1) and &1 not in seen))
    |> Enum.reduce(seen, &held_embedded(&1, MapSet.put(&2, &1)))
  end

  defp item_type({:array, type}), do: item_type(type)
  defp item_type(type), do: type

  defp attribute_issues({:attribute, meta, [name | _rest]}, resource, issue_meta) when is_atom(name) do
    with %{writable?: true} = attribute <- Info.attribute(resource, name),
         missing when is_binary(missing) <- missing(attribute.type, attribute.constraints) do
      [
        format_issue(issue_meta,
          message: "Attribute `#{name}` has no size bound. #{missing}",
          trigger: "#{name}",
          line_no: meta[:line]
        )
      ]
    else
      _bounded -> []
    end
  end

  defp attribute_issues(_entity, _resource, _issue_meta), do: []

  # The constraint a type lacks, as advice, or nil when the type is bounded.
  defp missing({:array, type}, constraints) do
    cond do
      not is_integer(constraints[:max_length]) ->
        "Add `constraints max_length: n` for the number of items."

      advice = missing(type, constraints[:items] || []) ->
        "For the items: " <> advice

      true ->
        nil
    end
  end

  defp missing(type, constraints) when type in @strings do
    if !is_integer(constraints[:max_length]), do: "Add `constraints max_length: n`."
  end

  # A map with declared fields is as large as its fields allow.
  defp missing(type, constraints) when type in @unsized_maps do
    case constraints[:fields] do
      [_field | _rest] = fields -> Enum.find_value(fields, &missing_in_field/1)
      _no_fields -> "Use `Varsel.Types.Map` with `constraints max_encoded_size: n`."
    end
  end

  defp missing(type, constraints) when type in @sized_maps do
    if !is_integer(constraints[:max_encoded_size]), do: "Add `constraints max_encoded_size: n`."
  end

  defp missing(type, constraints) do
    if NewType.new_type?(type) do
      missing(NewType.subtype_of(type), NewType.constraints(type, constraints))
    end
  end

  defp missing_in_field({name, field}) do
    case missing(Ash.Type.get_type(field[:type]), field[:constraints] || []) do
      nil -> nil
      advice -> "For the field `#{name}`: " <> advice
    end
  end
end
