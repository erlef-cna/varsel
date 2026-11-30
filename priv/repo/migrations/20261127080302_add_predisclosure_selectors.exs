defmodule Varsel.Repo.Migrations.AddPredisclosureSelectors do
  @moduledoc """
  Adds the kind of a pre-disclosure list, and the patterns and limits of a
  selector list. Existing lists are manual.
  """

  use Ecto.Migration

  def up do
    alter table(:predisclosure_lists) do
      add :kind, :text, null: false, default: "manual"
      add :purl_patterns, {:array, :text}, null: false, default: []
      add :repo_url_patterns, {:array, :text}, null: false, default: []
      add :max_tlp, :text, null: false, default: "green"
      add :max_lead, :duration
    end
  end

  def down do
    alter table(:predisclosure_lists) do
      remove :max_lead
      remove :max_tlp
      remove :repo_url_patterns
      remove :purl_patterns
      remove :kind
    end
  end
end
