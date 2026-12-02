# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrail.Retention do
  @moduledoc """
  How long the audit trail keeps a version.

  A version is kept for the retention period
  (`Varsel.AuditTrail.VersionRetention`) and then deleted by the daily
  `:purge`.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.AuditTrail,
    authorizers: [Ash.Policy.Authorizer],
    extensions: [AshOban]

  alias AshOban.Checks.AshObanInteraction
  alias Varsel.AuditTrail.Retention.Actions.Purge
  alias Varsel.Types.OkResult

  oban do
    scheduled_actions do
      schedule :purge, "0 4 * * *",
        action: :purge,
        worker_module_name: Varsel.AuditTrail.Retention.PurgeWorker,
        queue: :default,
        max_attempts: 3
    end
  end

  actions do
    action :purge, OkResult do
      description "Scheduled: deletes the versions of every resource that are older than the retention period."

      run Purge
    end
  end

  policies do
    policy action(:purge) do
      access_type :strict
      authorize_if AshObanInteraction
    end
  end
end
