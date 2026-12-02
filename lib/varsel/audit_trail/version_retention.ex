# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrail.VersionRetention do
  @moduledoc """
  Gives a paper-trail version resource the action that deletes its versions
  older than the retention period.

  Used through `version_extensions` on every versioned resource.
  `Varsel.AuditTrail.Retention` runs the action on each of them.
  """

  use Spark.Dsl.Extension, transformers: [__MODULE__.Transformer]

  @action :purge_expired
  @retention_months 1

  @doc "The name of the action on a version resource."
  @spec action() :: atom()
  def action, do: @action

  @doc "How many months a version is kept."
  @spec retention_months() :: pos_integer()
  def retention_months, do: @retention_months
end
