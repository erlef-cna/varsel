# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.GitHub.Client do
  @moduledoc """
  Builds every request Varsel sends to the GitHub REST API.

  `api/1` merges `config :varsel, :github_api`, which is where tests swap
  the transport for a plug.
  """

  @api_version "2022-11-28"

  @doc """
  A request to `api.github.com`. `opts` are Req options, `auth:` above all.
  """
  @spec api(keyword()) :: Req.Request.t()
  def api(opts \\ []) do
    [
      base_url: "https://api.github.com",
      retry: false,
      headers: [
        {"accept", "application/vnd.github+json"},
        {"x-github-api-version", @api_version}
      ]
    ]
    |> Kernel.++(opts)
    |> Kernel.++(transport())
    |> Req.new()
    |> Req.Request.prepend_request_steps(refuse_unsafe_path_params: &refuse_unsafe_path_params/1)
  end

  @name ~r/\A[A-Za-z0-9_.-]+\z/

  @doc """
  Whether `name` can be one path segment of a GitHub API path: an owner, a
  repository, a login or an id. The characters are the ones GitHub allows in
  those names. `.` and `..` are refused, because a path treats them as
  segments to resolve.
  """
  @spec name?(term()) :: boolean()
  def name?(name) when name in [".", ".."], do: false
  def name?(name) when is_binary(name), do: Regex.match?(@name, name)
  def name?(_name), do: false

  # Req puts a path parameter into the path as written, dots included.
  defp refuse_unsafe_path_params(request) do
    params = Req.Request.get_option(request, :path_params, [])

    case Enum.find(params, fn {_key, value} -> not name?(to_string(value)) end) do
      nil ->
        request

      {key, _value} ->
        Req.Request.halt(request, %ArgumentError{
          message: "#{key} is not a name GitHub could have"
        })
    end
  end

  defp transport, do: Application.get_env(:varsel, :github_api, [])
end
