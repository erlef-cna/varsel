# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrail.VersionRetention.Transformer do
  @moduledoc false

  use Spark.Dsl.Transformer

  import Ash.Expr

  alias Ash.Resource.Builder
  alias Ash.Resource.Change.Builtins
  alias Spark.Dsl.Transformer
  alias Varsel.AuditTrail.VersionRetention

  @impl Transformer
  def before?(_transformer), do: true

  @impl Transformer
  def transform(dsl_state) do
    months = VersionRetention.retention_months()
    expired = Builtins.filter(expr(version_inserted_at < ago(^months, :month)))

    with {:ok, change} <- Builder.build_action_change(expired) do
      Builder.add_action(dsl_state, :destroy, VersionRetention.action(),
        description: "Deletes the versions older than the retention period.",
        changes: [change]
      )
    end
  end
end
