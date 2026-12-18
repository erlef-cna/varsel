# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Repo do
  use AshPostgres.Repo,
    otp_app: :varsel

  @impl AshPostgres.Repo
  def installed_extensions do
    # Add extensions here, and the migration generator will install them.
    # btree_gist lets an exclusion constraint compare uuid/text for equality,
    # which is how `user_identities` keeps one address to one account.
    # pg_trgm matches the user search by word similarity.
    ["ash-functions", "citext", "btree_gist", "pg_trgm"]
  end

  # Don't open unnecessary transactions
  # will default to `false` in 4.0
  @impl AshPostgres.Repo
  def prefer_transaction? do
    false
  end

  @impl AshPostgres.Repo
  def min_pg_version do
    %Version{major: 17, minor: 9, patch: 0}
  end
end
