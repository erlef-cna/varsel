# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.Selector do
  @moduledoc """
  Whether a selector list takes a case, and why.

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

  @typedoc """
  Each condition of the decision: the patterns that matched and the value
  each matched, whether the TLP label is within the limit, and where the
  planned date stands against the lead.
  """
  @type explanation :: %{
          matches: [{pattern :: String.t(), value :: String.t()}],
          tlp: :ok | :too_restricted,
          lead: :no_limit | :ok | :no_date | {:joins_at, DateTime.t()}
        }

  @doc """
  The facts of a case loaded with its `:tlp`, `:planned_disclosure_at` and
  `affected_packages: [channels: [:purl]]`.
  """
  @spec facts(map()) :: facts()
  def facts(case_record) do
    packages = case_record.affected_packages

    %{
      purls:
        for(
          package <- packages,
          channel <- package.channels,
          is_binary(channel.purl),
          do: channel.purl
        ),
      repo_urls: for(%{repo_url: url} <- packages, not is_nil(url), do: to_string(url)),
      tlp_label: case_record.tlp.label,
      planned_disclosure_at: case_record.planned_disclosure_at
    }
  end

  @doc "Whether `list` takes a case with these `facts` at `now`."
  @spec takes?(map(), facts(), DateTime.t()) :: boolean()
  def takes?(list, facts, now), do: list |> explain(facts, now) |> taken?()

  @doc "Whether an explanation says the list takes the case."
  @spec taken?(explanation()) :: boolean()
  def taken?(%{matches: matches, tlp: tlp, lead: lead}), do: matches != [] and tlp == :ok and lead in [:no_limit, :ok]

  @doc "Each condition of whether `list` takes a case with these `facts` at `now`."
  @spec explain(map(), facts(), DateTime.t()) :: explanation()
  def explain(list, facts, now) do
    %{
      matches:
        matches(list.purl_patterns, facts.purls) ++
          matches(list.repo_url_patterns, facts.repo_urls),
      tlp:
        if(Label.rank(facts.tlp_label) <= Label.rank(list.max_tlp),
          do: :ok,
          else: :too_restricted
        ),
      lead: lead(list.max_lead, facts.planned_disclosure_at, now)
    }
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

  defp matches(patterns, values) do
    for pattern <- patterns, value <- values, glob_match?(pattern, value), do: {pattern, value}
  end

  defp lead(nil, _planned, _now), do: :no_limit
  defp lead(_lead, nil, _now), do: :no_date

  defp lead(lead, planned, now) do
    joins_at = DateTime.shift(planned, Duration.negate(lead))
    if DateTime.after?(joins_at, now), do: {:joins_at, joins_at}, else: :ok
  end
end
