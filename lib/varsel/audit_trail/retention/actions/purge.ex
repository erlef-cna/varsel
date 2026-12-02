# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrail.Retention.Actions.Purge do
  @moduledoc """
  Behind `Varsel.AuditTrail.Retention`'s `:purge`. Runs the retention action
  of every paper-trail version resource, one delete statement per resource.
  """

  use Ash.Resource.Actions.Implementation

  alias AshPaperTrail.Resource.Info
  alias Varsel.AuditTrail.VersionRetention

  @impl Ash.Resource.Actions.Implementation
  def run(_input, _opts, context) do
    opts =
      Varsel.ObanContext.forward(context,
        strategy: :atomic,
        return_errors?: true,
        stop_on_error?: true
      )

    Enum.each(version_resources(), fn resource ->
      Ash.bulk_destroy!(resource, VersionRetention.action(), %{}, opts)
    end)

    {:ok, :ok}
  end

  @doc "The version resource of every versioned resource in the application's domains."
  @spec version_resources() :: [Ash.Resource.t()]
  def version_resources do
    for domain <- Application.fetch_env!(:varsel, :ash_domains),
        resource <- Ash.Domain.Info.resources(domain),
        AshPaperTrail.Resource in Spark.extensions(resource),
        do: Info.version_resource(resource)
  end
end
