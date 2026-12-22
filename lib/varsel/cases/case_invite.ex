# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

# credo:disable-for-this-file AshCredo.Check.Design.MissingIdentity
# `email` is deliberately non-unique: one person is invited to every case that
# names them, and uniqueness lives on `unique_case_handle`.
defmodule Varsel.Cases.CaseInvite do
  @moduledoc """
  A case assignment waiting for someone who has no account here yet.

  Named by a provider handle, and becomes a `Varsel.Cases.CaseAssignment` when
  an identity for that handle appears
  (`Varsel.Accounts.UserIdentity.Changes.ClaimCaseInvites`). It grants nothing
  until then.

  The person is told once, by email, at the address their provider reports.
  The email carries no case content, only a sign-in link. The address is a
  POC-only field and leaves with the invite, or before it when hex.pm erases
  the account.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshOban],
    notifiers: [Ash.Notifier.PubSub]

  alias AshOban.Checks.AshObanInteraction
  alias Varsel.Accounts.Signals
  alias Varsel.Cases.Case
  alias Varsel.Cases.CaseInvite.Changes.DeliverInvite
  alias Varsel.Cases.CaseInvite.Changes.ResolveContact
  alias Varsel.Cases.CaseInvite.EmailStatus
  alias Varsel.Cases.CaseInvite.Strategy
  alias Varsel.Cases.CaseRole
  alias Varsel.Cases.Checks.WorksCase
  alias Varsel.Cases.Validations.ActedByPoc

  postgres do
    table "case_invites"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
    end
  end

  field_policies do
    field_policy_bypass :*, AshObanInteraction do
      authorize_if always()
    end

    # The address is personal data about someone who has no account here.
    field_policy :email do
      authorize_if actor_attribute_equals(:role, :poc)
    end

    field_policy :* do
      authorize_if always()
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    ignore_attributes [:inserted_at, :updated_at, :email]
    only_when_changed? true
    store_action_name? true
    belongs_to_actor :user, Varsel.Accounts.User, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  oban do
    triggers do
      trigger :email do
        action :send_email
        where expr(email_status == :pending)
        worker_module_name Varsel.Cases.CaseInvite.EmailWorker
        scheduler_module_name Varsel.Cases.CaseInvite.EmailScheduler
        queue :default
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end
    end
  end

  # Both updates are single-purpose system writes (the Oban send and hex.pm's
  # erasure), so neither is a default update to fall back on.
  # `:on_unaccepted_case` is reached only by the `:case_closed` listener.
  # credo:disable-for-next-line /MissingPrimaryAction|MissingCodeInterface/
  actions do
    defaults [:read]

    create :invite do
      emit Varsel.Cases.Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Invites someone to a case by their provider handle, and queues their invite email."
      primary? true
      accept [:case_id, :strategy, :username, :note, :role]

      argument :email, :string do
        description "The address to email when the provider lists none for the account."
      end

      argument :skip_email, :boolean do
        default false

        description "Send no invite email. Accepted only when the provider lists no address for the account."
      end

      argument :email_optional, :boolean do
        default false

        description """
        Invite without an email when the provider lists no address for the
        account. An address the provider lists is emailed as usual.
        """
      end

      change ResolveContact
      change run_oban_trigger(:email)
    end

    destroy :withdraw do
      description "Withdraws an invite that has not been claimed."

      emit Varsel.Cases.Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]
    end

    update :send_email do
      description "Oban worker action: sends the invite email for this row."
      accept []
      require_atomic? false

      change set_attribute(:email_status, :sent)
      change set_attribute(:emailed_at, &DateTime.utc_now/0)

      change DeliverInvite
    end

    update :erase_hex_contact do
      description """
      Applies hex.pm's notice that it erased an account (GDPR Article 19):
      clears the address on every hex.pm invite naming that username or
      address, and cancels an invite email still queued for it.
      """

      accept []

      argument :username, :ci_string, allow_nil?: false
      argument :email, :ci_string

      change filter(
               expr(
                 strategy == :hex and
                   (username == ^arg(:username) or
                      (not is_nil(^arg(:email)) and email == ^arg(:email)))
               )
             )

      change set_attribute(:email, nil)

      change set_attribute(:email_status, :erased),
        where: [attribute_equals(:email_status, :pending)]
    end

    read :for_identity do
      description "Internal: unclaimed invites naming a provider handle, for the sign-in claim."
      public? false

      argument :strategy, Strategy, allow_nil?: false
      argument :username, :ci_string, allow_nil?: false

      filter expr(strategy == ^arg(:strategy) and username == ^arg(:username))
    end

    read :on_unaccepted_case do
      description "Internal: the invites of a case the CNA never accepted, for withdrawal when it closes."
      public? false

      argument :case_id, :uuid, allow_nil?: false

      filter expr(case_id == ^arg(:case_id) and is_nil(case.accepted_at))
    end
  end

  policies do
    # The worker re-check reads with no actor; as a plain policy the
    # relationship filter below would narrow it to nothing.
    bypass action_type(:read) do
      access_type :strict
      authorize_if AshObanInteraction
    end

    policy action_type(:read) do
      authorize_if signal_in(Signals, :identity_linked)
      authorize_if expr(case.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # A case that closes before acceptance withdraws its open invites, and the
    # reporter's own withdrawal is one such close.
    policy action_type(:destroy) do
      authorize_if signal_in(Signals, :identity_linked)
      authorize_if signal_in(Varsel.Cases.Signals, :case_closed)
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_manage_people}
      authorize_if expr(case.can_manage_people(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # Inviting stays with people, apart from those a report's intake named.
    policy action_type(:create) do
      authorize_if accessing_from(Case, :invites)
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_manage_people}

      authorize_if expr(
                     exists(
                       case,
                       can_manage_people(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    policy action(:send_email) do
      access_type :strict
      authorize_if AshObanInteraction
    end

    # Only hex.pm says when it erased someone.
    policy action(:erase_hex_contact) do
      access_type :strict
      authorize_if actor_attribute_equals(:system, :hexpm_intake)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "case"

    publish_all :create, [[:case_id]]
    publish_all :destroy, [[:case_id]]
    publish :erase_hex_contact, [[:case_id]]
  end

  attributes do
    uuid_primary_key :id

    attribute :strategy, Strategy do
      description "The provider whose handle this invite names."
      allow_nil? false
      public? true
    end

    attribute :username, :ci_string do
      description "The handle at that provider, as the provider spells it."
      constraints max_length: 100
      allow_nil? false
      public? true
    end

    attribute :note, :string do
      description "Why this person was invited (optional)."
      constraints max_length: 2_000
      public? true
    end

    attribute :role, CaseRole do
      description "The role the person takes on the case once they accept. A maintainer's invite email states the non-response policy."
      allow_nil? false
      default :observer
      public? true
    end

    attribute :email, Varsel.Types.Email do
      description "The address the invite email goes to, when there is one."
      public? true
      sensitive? true
    end

    attribute :email_status, EmailStatus do
      description "What became of the invite email."
      allow_nil? false
      public? true
    end

    attribute :emailed_at, :utc_datetime_usec do
      description "When the invite email went out; nil until then."
      public? true
    end

    timestamps()
  end

  relationships do
    belongs_to :case, Case do
      allow_nil? false
      public? true
      attribute_writable? true
    end
  end

  signals_in do
    from Varsel.Cases.Signals do
      on :case_closed, :withdraw_on_close,
        action: :withdraw,
        read_action: :on_unaccepted_case,
        args: [:case_id]
    end
  end

  identities do
    identity :unique_case_handle, [:case_id, :strategy, :username]
  end
end
