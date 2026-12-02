# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.Cvelint do
  @moduledoc """
  Runs the `cvelint` binary (https://github.com/mprpic/cvelint) against a CVE
  record.

  E007 (invalid version string) is ignored, matching the configuration used in
  the CNA records repo.

  The executable is expected on `$PATH` (provided by devenv); override with

      config :varsel, :cvelint_bin, "/path/to/cvelint"

  A run is stopped after `:cvelint_timeout` milliseconds, and its report is
  refused when it is larger than `:cvelint_max_output_bytes`. Both are
  `:varsel` application config.
  """

  @ignored_rules "E007"

  @default_timeout to_timeout(second: 2)

  # 1 MiB. A finding is a few hundred bytes.
  @default_max_output_bytes 1_048_576

  @typedoc """
  Overrides for one run. Each defaults to the `:varsel` application config of
  the same name with the `cvelint_` prefix.
  """
  @type option() ::
          {:bin, String.t()} | {:timeout, pos_integer()} | {:max_output_bytes, pos_integer()}

  @doc """
  Lints a decoded CVE record map.

  Returns `:ok` or `{:error, [{code | nil, message, json_path | nil}]}`.
  """
  @spec lint(map(), [option()]) ::
          :ok | {:error, [{String.t() | nil, String.t(), String.t() | nil}]}
  def lint(cve_json, opts \\ []) when is_map(cve_json) do
    # cvelint silently skips ("not a CVE v5 JSON record") anything without an
    # assignerShortName — reject upfront instead of pretending it was linted.
    # Matching the record rather than reading a path through it also answers for
    # the wrong-shape cases, which callers can send.
    case cve_json do
      %{"cveMetadata" => %{"assignerShortName" => short_name}}
      when is_binary(short_name) and short_name != "" ->
        cve_json |> JSON.encode!() |> run(opts)

      %{"cveMetadata" => %{"assignerShortName" => short_name}}
      when not is_nil(short_name) and not is_binary(short_name) ->
        error("cveMetadata.assignerShortName must be a string", "cveMetadata.assignerShortName")

      %{"cveMetadata" => metadata} when is_map(metadata) ->
        error(
          "cveMetadata.assignerShortName is missing — cvelint skips records without it",
          "cveMetadata.assignerShortName"
        )

      %{"cveMetadata" => _not_an_object} ->
        error("cveMetadata must be an object", "cveMetadata")

      _no_metadata ->
        error("cveMetadata is missing", "cveMetadata")
    end
  end

  defp error(message, path), do: {:error, [{nil, message, path}]}

  defp run(input, opts) do
    bin = option(opts, :bin, :cvelint_bin, "cvelint")

    if System.find_executable(bin) do
      lint_via(bin, input, opts)
    else
      {:error, [{nil, "cvelint executable not found (is it installed and on $PATH?)", nil}]}
    end
  end

  defp option(opts, name, config_key, default) do
    Keyword.get_lazy(opts, name, fn -> Application.get_env(:varsel, config_key, default) end)
  end

  # Exile stops the program when the process that started it exits, so the
  # run lives in a task that the timeout can kill.
  defp lint_via(bin, input, opts) do
    timeout = option(opts, :timeout, :cvelint_timeout, @default_timeout)

    max_output_bytes =
      option(opts, :max_output_bytes, :cvelint_max_output_bytes, @default_max_output_bytes)

    task = Task.async(fn -> report(bin, input, max_output_bytes) end)

    case Task.yield(task, timeout) || Task.shutdown(task, :brutal_kill) do
      {:ok, result} -> result
      nil -> {:error, [{nil, "cvelint did not finish within #{timeout} ms", nil}]}
    end
  end

  defp report(bin, input, max_output_bytes) do
    [bin, "-format", "json", "-ignore", @ignored_rules, "-"]
    |> Exile.stream(input: [input], ignore_epipe: true)
    |> Stream.reject(&match?({:exit, _status}, &1))
    |> Enum.reduce_while({0, []}, fn chunk, {size, chunks} ->
      size = size + IO.iodata_length(chunk)

      if size > max_output_bytes,
        do: {:halt, :too_large},
        else: {:cont, {size, [chunk | chunks]}}
    end)
    |> case do
      :too_large ->
        {:error, [{nil, "cvelint produced a report larger than #{max_output_bytes} bytes", nil}]}

      {_size, chunks} ->
        chunks |> Enum.reverse() |> IO.iodata_to_binary() |> Varsel.JSON.decode!() |> to_errors()
    end
  rescue
    JSON.DecodeError -> {:error, [{nil, "cvelint produced no readable report", nil}]}
  end

  defp to_errors(%{"results" => results}) when results != [] do
    {:error, Enum.map(results, &parse_error/1)}
  end

  defp to_errors(_no_results), do: :ok

  defp parse_error(result) do
    code = result["errorCode"]
    message = "#{code} (#{result["ruleName"]}): #{result["errorText"]}"
    path = if result["errorPath"] == "", do: nil, else: result["errorPath"]
    {code, message, path}
  end
end
