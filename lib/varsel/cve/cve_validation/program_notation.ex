# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.CveValidation.ProgramNotation do
  @moduledoc """
  EEF policy check on the `modules` and `programRoutines` of each affected
  entry: each name uses the notation of the language of the entry's
  `programFiles`, and each routine names a module from `modules`.

  Elixir files take Erlang atom notation with the `'Elixir.'` prefix
  (`'Elixir.Foo.Parser':parse/2`). Erlang files take Erlang notation
  (`ssh_sftpd:handle_op/4`). Rust files take Rust paths
  (`comrak_nif::types::document::ex_document_to_comrak_ast`), and also the
  Elixir and Erlang notation of the NIF wrapper, which the cross-language
  reachability convention lists in the same entry.

  One rendered entry merges the modules and routines of all its files, so a
  name passes when it matches the notation of any language in the entry. An
  entry with a file in another language (C, JavaScript, Gleam) accepts any
  notation, and its routines are checked against `modules` only when they
  parse in a checked notation.
  """

  @languages [:elixir, :erlang, :rust]

  @extensions %{
    ".ex" => [:elixir],
    ".exs" => [:elixir],
    ".erl" => [:erlang],
    ".hrl" => [:erlang],
    ".yrl" => [:erlang],
    ".xrl" => [:erlang],
    ".escript" => [:erlang],
    ".rs" => [:rust, :elixir, :erlang]
  }

  @language_names %{elixir: "Elixir", erlang: "Erlang", rust: "Rust"}

  @erlang_atom ~S"(?:[a-z][A-Za-z0-9_@]*|'(?:[^'\\]|\\.)+')"
  @elixir_module ~S"'Elixir(?:\.[A-Z][A-Za-z0-9_]*)+'"
  @elixir_function ~S"(?:[a-z_][A-Za-z0-9_]*[!?]?|'(?:[^'\\]|\\.)+')"
  @rust_ident ~S"[A-Za-z_][A-Za-z0-9_]*"
  @rust_crate ~S"[A-Za-z_][A-Za-z0-9_-]*"

  @bare_atom_regex ~r/\A[a-z][A-Za-z0-9_@]*\z/
  @erlang_module_regex Regex.compile!("\\A#{@erlang_atom}\\z")
  @elixir_module_regex Regex.compile!("\\A#{@elixir_module}\\z")
  @rust_module_regex Regex.compile!("\\A#{@rust_crate}(?:::#{@rust_ident})*\\z")

  @erlang_routine_regex Regex.compile!("\\A(#{@erlang_atom}):#{@erlang_atom}/\\d+\\z")
  @elixir_routine_regex Regex.compile!("\\A(#{@elixir_module}):#{@elixir_function}/\\d+\\z")
  @rust_routine_regex Regex.compile!("\\A#{@rust_ident}(?:::#{@rust_ident})+\\z")

  @doc """
  Returns `{code, message, path}` for each finding in the record's affected
  entries.
  """
  def findings(cna) do
    cna
    |> Map.get("affected", [])
    |> List.wrap()
    |> Enum.with_index()
    |> Enum.flat_map(fn {affected, index} ->
      entry_findings(affected, "containers.cna.affected[#{index}]")
    end)
  end

  defp entry_findings(affected, path) when is_map(affected) do
    {languages, open?} = languages(affected["programFiles"])
    modules = List.wrap(affected["modules"])

    routines =
      affected["programRoutines"]
      |> List.wrap()
      |> Enum.map(&routine_name/1)

    module_findings(modules, languages, open?, path) ++
      routine_findings(routines, modules, languages, open?, path)
  end

  defp entry_findings(_affected, _path), do: []

  defp languages(files) do
    detected =
      files
      |> string_list()
      |> Enum.map(&Map.get(@extensions, Path.extname(&1)))

    languages = Enum.filter(@languages, &(&1 in List.flatten(detected)))
    {languages, detected == [] or nil in detected}
  end

  defp module_findings(_modules, _languages, true, _path), do: []

  defp module_findings(modules, languages, false, path) do
    modules
    |> Enum.with_index()
    |> Enum.filter(fn {module, _index} -> is_binary(module) end)
    |> Enum.reject(fn {module, _index} -> Enum.any?(languages, &module?(&1, module)) end)
    |> Enum.map(fn {module, index} ->
      {"EEF007", "module #{inspect(module)} is not in #{notation_names(languages)} notation", "#{path}.modules[#{index}]"}
    end)
  end

  defp routine_findings(routines, modules, languages, open?, path) do
    routines
    |> Enum.with_index()
    |> Enum.flat_map(fn {routine, index} ->
      routine_path = "#{path}.programRoutines[#{index}].name"
      parsed = Enum.flat_map(languages, &parse_routine(&1, routine))

      cond do
        not is_binary(routine) ->
          []

        parsed == [] and open? ->
          []

        parsed == [] ->
          [
            {"EEF008", "routine #{inspect(routine)} is not in #{notation_names(languages)} notation", routine_path}
          ]

        Enum.any?(parsed, fn {language, module} -> listed?(language, module, modules) end) ->
          []

        true ->
          [{_language, module} | _] = parsed

          [
            {"EEF009", "routine #{inspect(routine)} names module #{inspect(module)}, which is not in modules",
             routine_path}
          ]
      end
    end)
  end

  defp module?(:elixir, module), do: Regex.match?(@elixir_module_regex, module)
  defp module?(:erlang, module), do: Regex.match?(@erlang_module_regex, module)
  defp module?(:rust, module), do: Regex.match?(@rust_module_regex, module)

  defp parse_routine(_language, routine) when not is_binary(routine), do: []

  defp parse_routine(:elixir, routine) do
    case Regex.run(@elixir_routine_regex, routine, capture: :all_but_first) do
      [module] -> [{:elixir, module}]
      nil -> []
    end
  end

  defp parse_routine(:erlang, routine) do
    case Regex.run(@erlang_routine_regex, routine, capture: :all_but_first) do
      [module] -> [{:erlang, module}]
      nil -> []
    end
  end

  defp parse_routine(:rust, routine) do
    if Regex.match?(@rust_routine_regex, routine) do
      segments = String.split(routine, "::")
      [{:rust, segments |> Enum.drop(-1) |> Enum.join("::")}]
    else
      []
    end
  end

  defp listed?(:rust, module, modules) do
    segments = rust_segments(module)

    modules
    |> string_list()
    |> Enum.any?(&List.starts_with?(segments, rust_segments(&1)))
  end

  defp listed?(_atom_language, module, modules) do
    unquoted = unquote_atom(module)
    modules |> string_list() |> Enum.any?(&(unquote_atom(&1) == unquoted))
  end

  # Cargo package names may contain hyphens. The crate path spells them as
  # underscores.
  defp rust_segments(path) do
    path |> String.replace("-", "_") |> String.split("::")
  end

  defp unquote_atom("'" <> rest = atom) do
    bare = String.trim_trailing(rest, "'")
    if Regex.match?(@bare_atom_regex, bare), do: bare, else: atom
  end

  defp unquote_atom(atom), do: atom

  defp routine_name(%{"name" => name}), do: name
  defp routine_name(_routine), do: nil

  defp string_list(value), do: value |> List.wrap() |> Enum.filter(&is_binary/1)

  defp notation_names(languages) do
    names = Enum.map(languages, &Map.fetch!(@language_names, &1))

    case Enum.split(names, -1) do
      {[], [name]} -> name
      {names, [last]} -> Enum.join(names, ", ") <> " or " <> last
    end
  end
end
