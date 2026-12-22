# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Proposal do
  @moduledoc """
  A field-level change request against a case — the collaboration primitive
  for refining case data.

  A proposal addresses one thing: set a single field (on the case or on a
  child row), insert a child row, or delete one. The polymorphic target
  mechanism is documented on `Varsel.Cases.Proposal.Target`; the proposed
  value travels in a `%{"value" => ...}` envelope so "set to null" and
  "no value" stay distinguishable.

  Accepting a proposal applies it to the target inside one transaction, with
  the accepting user as actor (the paper trail on the target attributes the
  write to the approver; proposer provenance stays here). Competing open
  proposals for the same target/field are superseded automatically. Declining
  records a resolution note; authors can withdraw their own proposals.
  Counter-proposals link back via `parent_proposal_id`.

  Proposals can be *created* in every case state except `:closed` and
  `:merged`. They can only be *accepted* while the case content is editable
  (`:draft`/`:review`, and `:approved` for a POC).
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshStateMachine, AshPaperTrail.Resource, AshGraphql.Resource],
    fragments: [Varsel.Cases.Proposal.ProposeActions],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Accounts.User
  alias Varsel.Cases.Proposal.Changes.ApplyToTarget
  alias Varsel.Cases.Proposal.Changes.EnsureOpen
  alias Varsel.Cases.Proposal.Changes.NoteSweepReason
  alias Varsel.Cases.Proposal.Operation
  alias Varsel.Cases.Proposal.State
  alias Varsel.Cases.Proposal.Target
  alias Varsel.Cases.Proposal.Validations.CaseState
  alias Varsel.Cases.Proposal.Validations.ValidTarget
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc

  graphql do
    type :case_proposal
  end

  postgres do
    table "case_proposals"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :parent_proposal, on_delete: :nilify
      reference :author, on_delete: :nilify
      reference :resolved_by, on_delete: :nilify
    end

    custom_indexes do
      index [:case_id, :state]
      index [:target, :target_id, :field_name], where: "state = 'open'"
    end
  end

  state_machine do
    initial_states [:open]
    default_initial_state :open

    transitions do
      transition :accept, from: :open, to: :accepted
      transition :decline, from: :open, to: :declined
      transition :supersede, from: :open, to: :superseded
      transition :withdraw, from: :open, to: :withdrawn
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    attributes_as_attributes [:state]
    ignore_attributes [:inserted_at, :updated_at, :version]
    only_when_changed? true
    store_action_name? true
    belongs_to_actor :user, User, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  # `:list_competing` selects the rows the `:proposal_accepted` listener
  # supersedes, and nothing else reads it.
  # credo:disable-for-next-line AshCredo.Check.Design.MissingCodeInterface
  actions do
    read :read do
      description "Reads proposals."
      primary? true
      # Keyset pagination keeps the action streamable, which the bulk
      # :supersede update relies on.
      pagination keyset?: true, required?: false
    end

    read :list_for_case do
      description "All proposals of a case, newest first."
      argument :case_id, :uuid, allow_nil?: false
      filter expr(case_id == ^arg(:case_id))
      prepare build(sort: [inserted_at: :desc])
    end

    read :list_open_for_case do
      description "Open (unresolved) proposals of a case."
      argument :case_id, :uuid, allow_nil?: false
      filter expr(case_id == ^arg(:case_id) and state == :open)
      prepare build(sort: [inserted_at: :asc])
      pagination keyset?: true, required?: false
    end

    read :list_competing do
      public? false

      description """
      The open proposals an accepted one makes obsolete. A :set competes on
      its own field of the target row, a :delete on every field of it, and an
      :insert on nothing.
      """

      argument :proposal_id, :uuid, allow_nil?: false
      argument :case_id, :uuid, allow_nil?: false
      argument :operation, Operation, allow_nil?: false
      argument :target, Target, allow_nil?: false
      argument :target_id, :uuid
      argument :field_name, :string

      filter expr(
               case_id == ^arg(:case_id) and state == :open and id != ^arg(:proposal_id) and
                 target == ^arg(:target) and
                 (target_id == ^arg(:target_id) or
                    (is_nil(target_id) and is_nil(^arg(:target_id)))) and
                 (^arg(:operation) == :delete or field_name == ^arg(:field_name) or
                    (is_nil(field_name) and is_nil(^arg(:field_name)))) and
                 ^arg(:operation) != :insert
             )

      pagination keyset?: true, required?: false
    end

    read :list_orphaned do
      public? false

      description """
      The open proposals left dangling by a destroyed row: those addressing
      the row itself, and pending :insert proposals under it. The accepted
      :delete proposal that drove the destroy is being resolved, not
      orphaned, so it is excluded.
      """

      argument :target_id, :uuid, allow_nil?: false
      argument :driving_proposal_id, :uuid

      filter expr(
               state == :open and target_id == ^arg(:target_id) and
                 (is_nil(^arg(:driving_proposal_id)) or id != ^arg(:driving_proposal_id))
             )

      pagination keyset?: true, required?: false
    end

    create :propose do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      # The generic entry point behind every specialized propose_* action;
      # internal-only (private) but the resource's primary create.
      primary? true
      public? false

      description """
      Internal generic proposal writer backing the typed `propose_*` actions
      and the UI's batch/counter path. Sets one field (`:set`, field_name +
      value), inserts a child row (`:insert`, payload map), or deletes one
      (`:delete`, target_id); the value travels in a {"value": ...} envelope.
      Public callers use the typed `propose_*` actions instead. Payload rules
      live in `Varsel.Cases.Proposal.Validations.ValidTarget` and
      `Varsel.Cases.Proposable`.
      """

      accept [
        :case_id,
        :target,
        :target_id,
        :operation,
        :field_name,
        :proposed_value,
        :reasoning,
        :parent_proposal_id
      ]

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    # The specialized, strongly-typed propose_* create actions live in the
    # Varsel.Cases.Proposal.ProposeActions fragment (added via `fragments:`
    # above). They are the public MCP/GraphQL surface; the generic :propose
    # here stays private and backs them.

    update :accept do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Accepts a proposal: applies the change to its target (as the accepting
      user) and supersedes competing open proposals, all in one transaction.
      """

      primary? true

      accept [:resolution_note]
      require_atomic? false

      change get_and_lock_for_update()
      change EnsureOpen
      change transition_state(:accepted)
      change relate_actor(:resolved_by)
      change set_attribute(:resolved_at, &DateTime.utc_now/0)

      change ApplyToTarget

      emit Signals, :proposal_accepted,
        fields: [
          proposal_id: :id,
          case_id: :case_id,
          operation: :operation,
          target: :target,
          target_id: :target_id,
          field_name: :field_name
        ]
    end

    update :decline do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Declines a proposal with an optional resolution note."
      accept [:resolution_note]
      require_atomic? false

      change get_and_lock_for_update()
      change EnsureOpen
      change transition_state(:declined)
      change relate_actor(:resolved_by)
      change set_attribute(:resolved_at, &DateTime.utc_now/0)
    end

    update :withdraw do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "The author retracts their own open proposal."
      accept []
      require_atomic? false

      change get_and_lock_for_update()
      change EnsureOpen
      change transition_state(:withdrawn)
      change set_attribute(:resolved_at, &DateTime.utc_now/0)
    end

    update :supersede do
      description "Internal: marks a proposal obsolete (accepted competitor, deleted target row, or closed case)."
      accept [:resolution_note]
      require_atomic? false

      change get_and_lock_for_update()
      change EnsureOpen
      change transition_state(:superseded)
      change set_attribute(:resolved_at, &DateTime.utc_now/0)
      change NoteSweepReason
    end
  end

  policies do
    # Pre-flight visibility only (`Ash.can?`): at runtime this passes and the
    # `transition_state` validation stays the enforcement.
    policy action_type(:update) do
      authorize_if AshStateMachine.Checks.ValidNextState
    end

    # Whoever may read the case sees its proposals; authors always see their
    # own.
    policy action_type(:read) do
      authorize_if expr(case.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
      authorize_if relates_to_actor_via(:author)
    end

    # Every create action is a propose variant (the generic :propose plus the
    # specialized propose_* actions), so gate them by type rather than naming
    # each one. A create has no row to filter, so the case is asked through
    # `exists`, and a missing actor is refused up front.
    policy action_type(:create) do
      access_type :strict
      authorize_if actor_present()
    end

    policy action_type(:create) do
      authorize_if expr(exists(case, can_propose(actor_id: ^actor(:id), actor_role: ^actor(:role))))
    end

    # Resolving someone else's proposal is a reviewer's act, so it needs a role
    # as well as an assignment — an observer proposes and no more.
    policy action([:accept, :decline]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {Varsel.Cases.Checks.WorksCase, calculation: :can_decide_proposals}

      authorize_if expr(
                     exists(
                       case,
                       can_decide_proposals(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    # A repository URL reaches git egress only once a POC or an assigned
    # supporter wrote or accepted it.
    policy action(:accept) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if actor_attribute_equals(:role, :supporter)
      authorize_if expr(not sets_repo_url)
    end

    # Content freeze, mirroring the case and its child rows: a proposal applies
    # to content, so it may only be accepted while that content may change.
    policy action(:accept) do
      authorize_if expr(exists(case, content_editable(actor_role: ^actor(:role))))
    end

    policy action(:withdraw) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if relates_to_actor_via(:author)
    end

    policy action(:supersede) do
      authorize_if signal_in(Signals, :case_closed)
      authorize_if signal_in(Signals, :proposal_accepted)
      authorize_if signal_in(Signals, :proposal_target_destroyed)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "case_proposal"

    publish_all :create, [[:case_id]]
    publish_all :update, [[:case_id]]
  end

  # Every create action is a propose variant (the generic :propose plus the
  # specialized propose_* actions); these apply to all of them so each action
  # only declares its own payload and PackProposal change.
  changes do
    change relate_actor(:author), on: [:create]

    # The state-changing updates re-read the row via get_and_lock_for_update(),
    # so for them this lock can't fire; it protects any future update action
    # that skips the pessimistic lock, and keeps the pattern uniform.
    change optimistic_lock(:version), on: [:update]
  end

  validations do
    validate {CaseState,
              states: [:submitted, :triage, :draft, :review, :approved, :publishing, :published],
              message: "proposals cannot be created on a closed or merged case"},
             on: [:create]

    validate ValidTarget, on: [:create], only_when_valid?: true
  end

  attributes do
    uuid_primary_key :id

    attribute :version, :integer do
      description "Optimistic lock counter; every update bumps it and rejects stale snapshots."
      allow_nil? false
      default 1
      public? false
    end

    attribute :target, Target do
      description "Which kind of resource this proposal addresses."
      allow_nil? false
      public? true
    end

    attribute :target_id, :uuid do
      description """
      The addressed row (:set/:delete on a child), the parent affected_package
      (:insert of a package_channel/version_event), or nil (the case itself /
      an insert directly under the case). Deliberately no FK — polymorphic.
      """

      public? true
    end

    attribute :operation, Operation do
      allow_nil? false
      public? true
    end

    attribute :field_name, :string do
      description "The field a :set proposal changes."
      constraints max_length: 100
      public? true
    end

    attribute :proposed_value, Varsel.Types.Map do
      constraints max_encoded_size: 262_144

      description "Envelope {\"value\" => ...} carrying the proposed value or :insert row payload."

      public? true
    end

    attribute :reasoning, :string do
      description "Markdown justification for the proposed change."
      constraints max_length: 20_000
      public? true
    end

    attribute :state, State do
      description "Lifecycle state of the proposal."
      allow_nil? false
      default :open
      public? true
    end

    attribute :resolution_note, :string do
      description "Why the proposal was accepted/declined/superseded."
      constraints max_length: 2_000
      public? true
    end

    attribute :resolved_at, :utc_datetime_usec do
      public? true
    end

    attribute :applied_target_id, :uuid do
      description "For an accepted :insert — the id of the row it created."
      public? true
    end

    timestamps()
  end

  relationships do
    belongs_to :case, Varsel.Cases.Case do
      allow_nil? false
      public? true
      attribute_writable? true
    end

    # Nullable so the proposal outlives its author — see `Varsel.Cases.Comment`.
    belongs_to :author, User do
      description "Who made the proposal. Set from the actor; nil once they delete their account."
      allow_nil? true
      public? true
    end

    belongs_to :resolved_by, User do
      description "Who accepted or declined the proposal."
      allow_nil? true
      public? true
    end

    belongs_to :parent_proposal, __MODULE__ do
      description "The proposal this one counters."
      allow_nil? true
      public? true
      attribute_writable? true
    end

    has_many :counter_proposals, __MODULE__ do
      public? true
      destination_attribute :parent_proposal_id
    end

    has_many :comments, Varsel.Cases.Comment do
      public? true
      destination_attribute :proposal_id
    end
  end

  signals_in do
    from Signals do
      on :case_closed, :supersede, read_action: :list_open_for_case, args: [:case_id]

      on :proposal_accepted, :supersede_competing,
        action: :supersede,
        read_action: :list_competing,
        args: [:proposal_id, :case_id, :operation, :target, :target_id, :field_name]

      on :proposal_target_destroyed, :supersede_orphaned,
        action: :supersede,
        read_action: :list_orphaned,
        args: [:target_id, :driving_proposal_id]
    end
  end

  calculations do
    # A preset names its own repository, so a preset insert sets none.
    calculate :sets_repo_url,
              :boolean,
              expr(
                target == :affected_package and
                  ((operation == :set and field_name == "repo_url") or
                     (operation == :insert and
                        is_nil(fragment("(? -> 'value' ->> 'preset')", proposed_value)) and
                        not is_nil(fragment("(? -> 'value' ->> 'repo_url')", proposed_value))))
              ) do
      description "Whether accepting the proposal sets an affected package's repository URL."
      public? true
    end
  end
end
