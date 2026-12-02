# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.GitHubAdvisory.Refusal do
  @moduledoc """
  The sentence an action answers with, after its subject, when a write to
  GitHub was refused or GitHub could not be reached.
  """

  alias Varsel.GitHub.UserToken

  @typedoc """
  What was attempted:

  - `by:` the kind of credential that got the answer, as
    `Varsel.GitHub.Credentials.run/5` reports it.
  - `to:` the attempt in words that follow "permission to".
  - `on:` the repository, as `owner/repo`.
  """
  @type attempt :: [by: :user | :installation | :public_read, to: String.t(), on: String.t()]

  @detail_limit 300

  @doc """
  The sentence for `answer`, a `Varsel.GitHub.Advisories` result that is not
  `{:ok, _}`. `not_found` is the sentence for `:not_found`, which each action
  states in its own terms.
  """
  @spec message(:not_found | {:error, term()}, String.t(), attempt()) :: String.t()
  def message(:not_found, not_found, _attempt), do: not_found
  def message({:error, :unauthorized}, _not_found, _attempt), do: UserToken.message(:unauthorized)

  def message({:error, :rate_limited} = answer, _not_found, attempt), do: "was refused: #{cause(answer, attempt)}"

  def message({:error, {:http, 403, _body}} = answer, _not_found, attempt), do: "was refused: #{cause(answer, attempt)}"

  def message({:error, {:http, status, _body}} = answer, _not_found, attempt) when status >= 500,
    do: "failed: #{cause(answer, attempt)}"

  def message({:error, {:http, _status, _body}} = answer, _not_found, attempt),
    do: "was refused by #{cause(answer, attempt)}"

  def message({:error, _reason} = answer, _not_found, attempt), do: cause(answer, attempt)

  @doc """
  The `not_found` sentence of an action on an advisory. GitHub answers not
  found for an advisory the credential may not see too.
  """
  @spec no_such_advisory() :: String.t()
  def no_such_advisory,
    do: "was refused: GitHub shows no such advisory. It does not exist, or the credential used cannot see it"

  @doc """
  Why GitHub did not do what `attempt` describes, as a clause an action puts
  after its own words. `answer` is an `{:error, _}` result of
  `Varsel.GitHub.Advisories`.
  """
  @spec cause({:error, term()}, attempt()) :: String.t()
  def cause({:error, :unauthorized}, _attempt), do: "GitHub no longer accepts the credential"

  def cause({:error, :rate_limited}, attempt), do: "the GitHub rate limit of #{who(attempt)} is used up. Try again later"

  def cause({:error, {:http, 403, body}}, attempt) do
    "#{who(attempt)} does not have permission to #{attempt[:to]} on #{attempt[:on]}#{said(body)}"
  end

  def cause({:error, {:http, status, _body}}, _attempt) when status >= 500,
    do: "GitHub had an error (HTTP #{status}). Try again later"

  def cause({:error, {:http, status, body}}, _attempt) do
    case detail(body) do
      nil -> "GitHub (HTTP #{status})"
      detail -> "GitHub: #{detail}"
    end
  end

  def cause({:error, _reason}, _attempt), do: "could not reach GitHub"

  defp who(attempt) do
    case attempt[:by] do
      :user -> "your GitHub account"
      _app -> "the EEF CNA app"
    end
  end

  defp said(body) do
    case detail(body) do
      nil -> ""
      detail -> " (GitHub: #{detail})"
    end
  end

  # GitHub states what to fix in `message`, and for a validation failure in
  # `errors` too.
  defp detail(%{"message" => message} = body) when is_binary(message) do
    [message | body |> Map.get("errors") |> List.wrap() |> Enum.flat_map(&error_detail/1)]
    |> Enum.uniq()
    |> Enum.join(". ")
    |> bound()
  end

  defp detail(_body), do: nil

  defp error_detail(error) when is_binary(error), do: [error]
  defp error_detail(%{"message" => message}) when is_binary(message), do: [message]

  defp error_detail(%{"field" => field, "code" => code}) when is_binary(field) and is_binary(code),
    do: ["#{field}: #{code}"]

  defp error_detail(_error), do: []

  defp bound(text) do
    if String.length(text) > @detail_limit,
      do: String.slice(text, 0, @detail_limit) <> "…",
      else: text
  end
end
