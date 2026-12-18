# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Notifications.Notification do
  @moduledoc """
  One row per user, kind and case.

  Repeated events of the same kind on the same subject absorb into the
  subject's unread row: `:record` upserts on `unread_per_subject` and bumps
  `count`. Once the row is read, the next matching event starts a new row.

  `:fan_out`, `:record`, `:resolve`, `:mark_emailed`, `:send_email` and
  `:send_digests` are reachable only through the AshOban bypass (the signal
  jobs and the email and digest workers).
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Notifications,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshOban],
    notifiers: [Ash.Notifier.PubSub]

  alias AshOban.Checks.AshObanInteraction
  alias Varsel.Accounts.User
  alias Varsel.Cases.Case
  alias Varsel.Notifications.Kind
  alias Varsel.Notifications.Notification.Actions.FanOut
  alias Varsel.Notifications.Notification.Actions.SendDigests
  alias Varsel.Notifications.Notification.Changes.DeliverImmediate
  alias Varsel.Types.OkResult

  # Ash.Actions.Read.Relationships carries only context[:shared] into a
  # related query, not context[:private].
  @delivery {AshOban.Signals, queue: :default, max_attempts: 3, shared_context: [:ash_oban?]}

  postgres do
    table "notifications"
    repo Varsel.Repo

    references do
      reference :user, on_delete: :delete
      reference :case, on_delete: :delete
    end

    identity_wheres_to_sql unread_per_subject: "read_at IS NULL"
  end

  oban do
    triggers do
      trigger :email do
        action :send_email

        where expr(
                email_requested and is_nil(emailed_at) and is_nil(read_at) and
                  user.notification_email_mode == :immediate
              )

        worker_module_name Varsel.Notifications.Notification.EmailWorker
        scheduler_module_name Varsel.Notifications.Notification.EmailScheduler
        queue :default
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end
    end

    scheduled_actions do
      schedule :send_digests, "0 7 * * *",
        action: :send_digests,
        worker_module_name: Varsel.Notifications.Notification.SendDigestsWorker,
        queue: :default,
        max_attempts: 3
    end
  end

  actions do
    read :read do
      description "Plain read, narrowed to the acting user's own rows by policy."
      primary? true
      pagination keyset?: true, required?: false
    end

    create :record do
      description "Records one event, absorbing it into the subject's unread row if one exists."
      primary? true
      accept [:kind, :user_id, :case_id, :email_requested]

      upsert? true
      upsert_identity :unread_per_subject
      upsert_fields [:last_event_at, :email_requested]

      change set_attribute(:last_event_at, &DateTime.utc_now/0)
      change atomic_update(:count, expr(count + 1))
      change run_oban_trigger(:email)
    end

    read :list_mine do
      description "The acting user's notifications, most recent first."
      prepare build(sort: [last_event_at: :desc])

      pagination offset?: true,
                 keyset?: true,
                 countable: :by_default,
                 default_limit: 25,
                 required?: false
    end

    read :unread_disclosure_overdue do
      description "The unread overdue-disclosure reminders of one case, for every user."
      argument :case_id, :uuid, allow_nil?: false
      filter expr(case_id == ^arg(:case_id) and kind == :disclosure_overdue and is_nil(read_at))
    end

    read :unread_github_advisory_concluded do
      description "The unread notices that one case's GitHub advisory was closed or published, for every user."
      argument :case_id, :uuid, allow_nil?: false

      filter expr(
               case_id == ^arg(:case_id) and
                 kind in [:github_advisory_published, :github_advisory_closed] and
                 is_nil(read_at)
             )
    end

    read :unread_mine do
      description "The acting user's unread notifications."
      filter expr(is_nil(read_at))
    end

    update :mark_read do
      description "Marks a notification as read; a row already read keeps its timestamp."
      primary? true
      accept []
      change atomic_update(:read_at, expr(coalesce([read_at, now()])))
    end

    update :mark_unread do
      description "Marks a notification as unread again."
      accept []
      change set_attribute(:read_at, nil)
    end

    update :mark_case_read do
      description """
      Marks the acting user's unread notifications for one case as read,
      limited to `kinds` when it is given. A page marks read only the kinds
      it shows, so the bell keeps pointing at what has not been seen.
      """

      accept []

      argument :case_id, :uuid, allow_nil?: false

      argument :kinds, {:array, Kind} do
        description "The kinds to mark read. Every kind when absent."
        allow_nil? true
        constraints min_length: 1
      end

      change filter(
               expr(
                 case_id == ^arg(:case_id) and is_nil(read_at) and
                   (is_nil(^arg(:kinds)) or kind in ^arg(:kinds))
               )
             )

      change set_attribute(:read_at, &DateTime.utc_now/0)
    end

    update :resolve do
      description "Marks a notification read because someone did what it asked for."
      accept []
      change atomic_update(:read_at, expr(coalesce([read_at, now()])))
    end

    update :mark_emailed do
      description "Stamps the notification as emailed."
      accept []
      change set_attribute(:emailed_at, &DateTime.utc_now/0)
    end

    update :send_email do
      description "Oban worker action: sends the immediate notification email for this row."
      accept []
      require_atomic? false

      change set_attribute(:emailed_at, &DateTime.utc_now/0)

      change DeliverImmediate
    end

    action :send_digests, OkResult do
      description """
      Scheduled entry point for the daily digest: for every user in
      :daily_digest mode with unemailed, unread rows, sends one digest email
      grouped by kind and stamps every row it covers as emailed.
      """

      run SendDigests
    end

    action :fan_out do
      description "Signal listener: records a notification for each user in the signal's audience."
      transaction? true

      argument :signal, :struct do
        description "The signal that raised the notification. `FanOut` lists the ones it takes."
        allow_nil? false
      end

      run FanOut
    end
  end

  policies do
    # The worker re-check reads with no actor; as a plain policy the ownership
    # filter below would narrow it to `user_id == nil`.
    bypass action_type(:read) do
      access_type :strict
      authorize_if AshObanInteraction
    end

    policy action_type(:read) do
      access_type :strict
      authorize_if actor_present()
    end

    policy action_type(:read) do
      authorize_if expr(user_id == ^actor(:id))
    end

    policy action([:mark_read, :mark_unread, :mark_case_read]) do
      authorize_if expr(user_id == ^actor(:id))
    end

    policy action([:record, :fan_out, :resolve, :mark_emailed, :send_email, :send_digests]) do
      access_type :strict
      authorize_if AshObanInteraction
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "notification"

    publish_all :create, [[:user_id]]
    publish_all :update, [[:user_id]]
  end

  attributes do
    uuid_primary_key :id

    attribute :kind, Kind do
      description "The event kind this notification was raised for."
      allow_nil? false
      public? true
    end

    attribute :count, :integer do
      description "How many events have absorbed into this row while it stayed unread."
      allow_nil? false
      default 1
      public? true
    end

    attribute :last_event_at, :utc_datetime_usec do
      description "When the most recent absorbed event happened."
      allow_nil? false
      public? true
    end

    attribute :read_at, :utc_datetime_usec do
      description "When the user marked this notification read; nil while unread."
      public? true
    end

    attribute :emailed_at, :utc_datetime_usec do
      description "When the notification email for this row was sent; nil until then."
      public? true
    end

    attribute :email_requested, :boolean do
      description "Whether the recipient's preferences ask for an email for this row, as of the latest absorbed event."
      allow_nil? false
      default false
      public? true
    end

    timestamps()
  end

  relationships do
    belongs_to :user, User do
      description "Who this notification is for."
      allow_nil? false
      public? true
      attribute_writable? true
    end

    belongs_to :case, Case do
      description "The case this notification is about."
      allow_nil? false
      public? true
      attribute_writable? true
    end
  end

  signals_in do
    from Varsel.Cases.Signals do
      on :report_submitted, :notify_report_submitted, action: :fan_out, delivery: @delivery
      on :review_requested, :notify_review_requested, action: :fan_out, delivery: @delivery
      on :case_published, :notify_case_published, action: :fan_out, delivery: @delivery
      on :record_drifted, :notify_record_drifted, action: :fan_out, delivery: @delivery
      on :disclosure_overdue, :notify_disclosure_overdue, action: :fan_out, delivery: @delivery

      on :github_advisory_concluded, :notify_github_advisory_concluded,
        action: :fan_out,
        delivery: @delivery

      on :case_shared, :notify_case_shared, action: :fan_out, delivery: @delivery

      on :case_published, :resolve_github_advisory_concluded,
        action: :resolve,
        read_action: :unread_github_advisory_concluded,
        args: [case_id: :case_id],
        delivery: @delivery

      on :planned_disclosure_changed, :resolve_disclosure_overdue,
        action: :resolve,
        read_action: :unread_disclosure_overdue,
        args: [case_id: :case_id],
        delivery: @delivery

      on :comment_posted, :notify_comment_posted, action: :fan_out, delivery: @delivery
      on :users_mentioned, :notify_users_mentioned, action: :fan_out, delivery: @delivery
      on :proposal_opened, :notify_proposal_opened, action: :fan_out, delivery: @delivery
      on :case_assigned, :notify_case_assigned, action: :fan_out, delivery: @delivery
    end
  end

  identities do
    # The partial index (unread rows only) is what keeps a read row from
    # being reopened by a later event.
    identity :unread_per_subject, [:user_id, :kind, :case_id],
      where: expr(is_nil(read_at)),
      nils_distinct?: false
  end
end
