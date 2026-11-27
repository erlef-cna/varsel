# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.Selector do
  @moduledoc """
  Whether a selector list takes a case.

  A list takes a case when all of these hold: an affected package matches one
  of the list's patterns, the case's TLP label is no more restricted than the
  list's maximum, and the planned disclosure date is within the list's maximum
  lead. A list with no maximum lead takes a case whatever its date. A list with
  one takes no case without a date.

  A pattern is a glob: `*` matches any run of characters, everything else is
  literal and case-sensitive, and the pattern must match the whole value.
  """

  alias Varsel.Cases.Case.Tlp.Label

  @typedoc "What the decision needs to know about a case."
  @type facts :: %{
          purls: [String.t()],
          repo_urls: [String.t()],
          tlp_label: Label.t(),
          planned_disclosure_at: DateTime.t() | nil
        }

  @doc "Whether `list` takes a case with these `facts` at `now`."
  @spec takes?(map(), facts(), DateTime.t()) :: boolean()
  def takes?(list, facts, now) do
    matches_package?(list, facts) and Label.rank(facts.tlp_label) <= Label.rank(list.max_tlp) and
      within_lead?(list.max_lead, facts.planned_disclosure_at, now)
  end

  @doc "Whether the glob `pattern` matches the whole of `value`."
  @spec glob_match?(String.t(), String.t()) :: boolean()
  def glob_match?(pattern, value) do
    regex =
      pattern
      |> String.split("*")
      |> Enum.map_join(".*", &Regex.escape/1)

    Regex.match?(~r/\A#{regex}\z/s, value)
  end

  defp matches_package?(list, facts) do
    any_match?(list.purl_patterns, facts.purls) or
      any_match?(list.repo_url_patterns, facts.repo_urls)
  end

  defp any_match?(patterns, values) do
    Enum.any?(patterns, fn pattern -> Enum.any?(values, &glob_match?(pattern, &1)) end)
  end

  defp within_lead?(nil, _planned, _now), do: true
  defp within_lead?(_lead, nil, _now), do: false

  defp within_lead?(lead, planned, now) do
    not DateTime.after?(DateTime.shift(planned, Duration.negate(lead)), now)
  end
end
