defmodule Varsel.Repo.Migrations.DropSignInDetailsFromTokenVersions do
  use Ecto.Migration

  def up do
    execute """
    UPDATE tokens_versions
    SET changes = changes - 'extra_data'
    WHERE changes ? 'extra_data'
    """
  end

  def down, do: :ok
end
