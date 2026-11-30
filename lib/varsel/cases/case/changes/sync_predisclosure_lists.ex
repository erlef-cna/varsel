# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Changes.SyncPredisclosureLists do
  @moduledoc """
  Puts the case on every selector list that takes it now
  (`Varsel.Predisclosure.Selector`). A case stays on the lists it is already
  on, so nothing leaves.
  """

  use Ash.Resource.Change

  alias Varsel.Predisclosure.PredisclosureList
  alias Varsel.Predisclosure.Selector

  require Ash.Query

  @impl Ash.Resource.Change
  def change(changeset, _opts, context) do
    Ash.Changeset.before_action(changeset, &sync(&1, Varsel.ObanContext.forward(context)))
  end

  defp sync(changeset, opts) do
    case_record =
      Ash.load!(
        changeset.data,
        [:predisclosure_lists, affected_packages: [channels: [:purl]]],
        opts
      )

    on_case = MapSet.new(case_record.predisclosure_lists, & &1.id)
    facts = facts(case_record)
    now = DateTime.utc_now()

    list_ids =
      PredisclosureList
      |> Ash.Query.filter(kind == :selector)
      |> Ash.read!(opts)
      |> Enum.filter(&(not MapSet.member?(on_case, &1.id) and Selector.takes?(&1, facts, now)))
      |> Enum.map(& &1.id)

    if list_ids == [] do
      changeset
    else
      Ash.Changeset.manage_relationship(changeset, :predisclosure_lists, list_ids, type: :append)
    end
  end

  defp facts(case_record) do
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
end
