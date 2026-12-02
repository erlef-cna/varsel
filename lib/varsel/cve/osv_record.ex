# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.OsvRecord do
  @moduledoc """
  The OSV document derived from a published `CveRecord`.

  This resource owns the entire OSV lifecycle — the CVE side carries nothing
  but the `osv_record` relationship:

  - The scheduled `:create_missing` action finds published CVE records
    without an OSV record (a cheap SQL anti-join) and derives one for each
    convertible record. Records without an OSV representation (no hex/git
    affected entries) are skipped.

  - The `:sync` trigger re-derives each record on its own clock — when its
    parent's `cve_json` changed since the last sync (`synced_at <
    cve_record.date_updated`), when the last sync is older than 24 hours
    (refreshing the enumerated hex.pm versions), or when the parent was
    rejected. There is no bulk resync.

  - A CVE record that is published or rejected (`Varsel.CVE.Signals`)
    runs both in a job right away. The 15-minute schedulers catch the
    changes no signal reports, such as external MITRE edits.

  `modified_at` mirrors the document's `modified` timestamp and only
  advances when `content_hash` — the hash of the document without
  `modified` — changes, so upstream consumers (osv.dev) re-import exactly
  when something changed, including when a new hex.pm release lands inside
  an affected range.

  A record whose CVE is rejected or becomes non-convertible is withdrawn
  (`withdrawn_at` set, `withdrawn` added to the document) rather than
  deleted, telling OSV consumers to drop it. A withdrawn record is only
  revisited when its parent changes again — and is un-withdrawn if that
  change made it convertible again.
  """
  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.CVE,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshOban, AshGraphql.Resource]

  import Ash.Expr

  alias Varsel.CVE.CveRecord
  alias Varsel.CVE.OsvConverter
  alias Varsel.CVE.OsvRecord.Actions.CreateMissing
  alias Varsel.CVE.Signals
  alias Varsel.HexPm
  alias Varsel.Types.OkResult

  # An executing job does not count toward uniqueness: it may have read the
  # CVE record before the newest change committed.
  @sync_delivery {AshOban.Signals,
                  queue: :osv_sync,
                  max_attempts: 3,
                  unique: [keys: [:cve_record_id], states: [:available, :scheduled, :retryable]]}

  graphql do
    type :osv_record
  end

  postgres do
    table "osv_records"
    repo Varsel.Repo

    references do
      reference :cve_record, on_delete: :delete
    end
  end

  oban do
    triggers do
      trigger :sync do
        action :sync

        # Per-record staleness check instead of a bulk resync. Only the
        # terminal :rejected state withdraws — transient states (e.g.
        # :pending_update while a push to MITRE is in flight) leave the OSV
        # record untouched. Withdrawn records are only revisited when their
        # parent changes again.
        where expr(
                (is_nil(withdrawn_at) and
                   ((cve_record.state == :published and
                       (synced_at < ago(24, :hour) or synced_at < cve_record.date_updated)) or
                      cve_record.state == :rejected)) or
                  (not is_nil(withdrawn_at) and cve_record.state == :published and
                     synced_at < cve_record.date_updated)
              )

        worker_module_name Varsel.CVE.OsvRecord.SyncWorker
        scheduler_module_name Varsel.CVE.OsvRecord.SyncScheduler
        queue :osv_sync
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end
    end

    scheduled_actions do
      schedule :create_missing, "*/15 * * * *",
        action: :create_missing,
        worker_module_name: Varsel.CVE.OsvRecord.CreateMissingWorker,
        queue: :osv_sync,
        max_attempts: 3
    end
  end

  actions do
    defaults [:read]

    read :list_feed do
      description "Lists all OSV records for the /osv/all.json feed."
      prepare build(sort: [osv_id: :asc])
    end

    create :create do
      description "Persists a derived OSV record, upserting on the parent CVE record."

      accept [:osv_id, :cve_record_id, :osv_json, :content_hash, :modified_at, :synced_at]

      # Concurrent runs racing the create_missing anti-join collapse into an
      # idempotent upsert instead of a unique violation.
      upsert? true
      upsert_identity :unique_cve_record
      upsert_fields [:osv_id, :osv_json, :content_hash, :modified_at, :synced_at]
    end

    action :create_missing, OkResult do
      description """
      Creates OSV records for published CVE records that do not have one yet.
      Published records without an OSV representation are skipped and checked
      again on the next run. Failures are isolated per record — the job only
      raises (for the Oban retry) after all records were attempted.
      """

      argument :signal, Signals.CveRecordPublished do
        description "The publish that left a record without an OSV document, when one runs the action."
        allow_nil? true
      end

      run CreateMissing
    end

    update :sync do
      description """
      Oban worker action: re-derives the OSV document from the parent CVE
      record and refreshes the enumerated hex.pm affected versions.
      Idempotent — the OSV modified timestamp only advances when the derived
      content actually changed.
      """

      accept []
      require_atomic? false

      change Varsel.CVE.OsvRecord.Changes.Sync
    end
  end

  policies do
    bypass AshOban.Checks.AshObanInteraction do
      authorize_if always()
    end

    # OSV records are derived from published CVE data and fully public.
    policy action_type(:read) do
      authorize_if always()
    end
  end

  attributes do
    uuid_primary_key :id

    attribute :osv_id, :string do
      description "The OSV identifier, e.g. EEF-CVE-2025-12345."
      constraints max_length: 100
      allow_nil? false
      public? true
    end

    # Rendered by the application from the CVE record.
    # credo:disable-for-next-line Varsel.Credo.Check.UnboundedAttribute
    attribute :osv_json, :map do
      description "The full OSV document as served to consumers."
      allow_nil? false
      public? true
    end

    attribute :content_hash, :string do
      description "Hash of the OSV document without its modified timestamp."
      constraints max_length: 100
      allow_nil? false
    end

    attribute :modified_at, :utc_datetime_usec do
      description "Mirrors the document's modified timestamp; advances only on content changes."
      allow_nil? false
      public? true
    end

    attribute :synced_at, :utc_datetime_usec do
      description "When the document was last checked against the parent CVE record and hex.pm."
      allow_nil? false
    end

    attribute :withdrawn_at, :utc_datetime_usec do
      description "Set when the underlying CVE was rejected or stopped being convertible."
      public? true
    end

    timestamps()
  end

  relationships do
    belongs_to :cve_record, CveRecord do
      allow_nil? false
    end
  end

  signals_in do
    from Signals do
      on :cve_record_published, :sync_published,
        action: :sync,
        get_by: [cve_record_id: :cve_record_id],
        delivery: @sync_delivery

      on :cve_record_rejected, :sync_rejected,
        action: :sync,
        get_by: [cve_record_id: :cve_record_id],
        delivery: @sync_delivery

      # Unique by listener alone: one waiting run covers every record
      # published before it starts.
      on :cve_record_published, :create_missing,
        delivery:
          {AshOban.Signals,
           queue: :osv_sync, max_attempts: 3, unique: [keys: [], states: [:available, :scheduled, :retryable]]}
    end
  end

  identities do
    identity :unique_osv_id, [:osv_id]
    identity :unique_cve_record, [:cve_record_id]
  end

  # Derives the full OSV document (with enumerated hex.pm versions) and its
  # content hash from a CVE record.
  # Only the terminal :rejected state skips (and thereby withdraws); other
  # non-published states defer until the parent settles.
  # Public for the create_missing action and the Changes.Sync change.
  @doc false
  def derive(%CveRecord{state: :rejected}), do: {:skip, "CVE record is rejected"}

  def derive(%CveRecord{state: :published, cve_json: cve_json}) do
    with {:ok, osv} <- OsvConverter.convert(cve_json),
         {:ok, osv} <- OsvConverter.enumerate_affected_versions(osv, &HexPm.package_versions/1) do
      {:ok, osv, OsvConverter.content_hash(osv)}
    end
  end

  def derive(%CveRecord{}), do: :defer

  @doc false
  def stamp_modified(osv, %DateTime{} = at), do: Map.put(osv, "modified", DateTime.to_iso8601(at))
end
