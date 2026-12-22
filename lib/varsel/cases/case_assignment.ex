# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseAssignment do
  @moduledoc """
  Grants a user access to one specific case, in a `Varsel.Cases.CaseRole`.

  What that access amounts to depends on the user's role: a supporter edits,
  a user without a role reads, comments and proposes. POCs have full access
  regardless. A POC or supporter is a coordinator or maintainer on a case,
  never an observer, also when they gain the role after being assigned. A pre-disclosure list is the other way to see a case, and gives
  only the access of a user without a role (`Varsel.Predisclosure`).
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Accounts.Signals
  alias Varsel.Accounts.User
  alias Varsel.Cases.Case
  alias Varsel.Cases.CaseAssignment.Changes.ClaimInvites
  alias Varsel.Cases.CaseAssignment.Changes.CoordinatorForStaff
  alias Varsel.Cases.CaseAssignment.Changes.EnlistPocs
  alias Varsel.Cases.Changes.EmitWhenWritten
  alias Varsel.Cases.Validations.ActedByPoc

  graphql do
    type :case_assignment
  end

  postgres do
    table "case_assignments"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :user, on_delete: :delete
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    ignore_attributes [:inserted_at, :updated_at]
    only_when_changed? true
    store_action_name? true
    belongs_to_actor :user, User, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  # `:claim_invites` is reached only by the `:identity_linked` listener, and
  # `:make_coordinator` only by the `:role_changed` one. Their policies
  # authorize nothing else.
  # credo:disable-for-next-line AshCredo.Check.Design.MissingCodeInterface
  actions do
    defaults [:read]

    read :github_collaborator do
      description "The assignment of `user_id` on `case_id`, when that user has a GitHub login."
      get? true

      argument :case_id, :uuid, allow_nil?: false
      argument :user_id, :uuid, allow_nil?: false

      filter expr(
               case_id == ^arg(:case_id) and user_id == ^arg(:user_id) and
                 not is_nil(user.github_username)
             )

      prepare build(load: [user: [:github_username]])
    end

    create :assign do
      description """
      Grants a user access to a case, in a case role. A user who has access
      keeps the assignment they have. A POC or supporter assigned as an
      observer becomes a coordinator.
      """

      primary? true
      accept [:case_id, :user_id, :note, :role]
      upsert? true
      upsert_identity :unique_case_user
      upsert_condition expr(false)
      return_skipped_upsert? true

      change CoordinatorForStaff

      emit Varsel.Cases.Signals, :case_assigned,
        dynamic?: true,
        description: "When the user did not have access to the case yet."

      change {EmitWhenWritten, signal: :case_assigned, fields: [:case_id, :user_id]}

      emit Varsel.Cases.Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]
    end

    create :enlist do
      description """
      Internal: makes a POC who acted on a case its coordinator. A POC who
      has access keeps the assignment they have.
      """

      public? false
      accept [:case_id, :user_id]
      upsert? true
      upsert_identity :unique_case_user
      upsert_fields [:role]
      upsert_condition expr(false)
      change set_attribute(:role, :coordinator)
    end

    action :enlist_pocs do
      description "Internal: makes each POC who acted on a case its coordinator."
      argument :signals, {:array, Varsel.Cases.Signals.PocActed}, allow_nil?: false
      run EnlistPocs
    end

    destroy :unassign do
      description "POC revokes a user's access to a case."
    end

    update :set_role do
      description "Changes a user's role on a case. A POC or supporter set to observer becomes a coordinator."
      primary? true
      accept [:role]
      require_atomic? false
      change CoordinatorForStaff

      emit Varsel.Cases.Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]
    end

    read :observed_by do
      description "Internal: the cases a user observes, for raising them once they hold a CNA role."
      public? false

      argument :user_id, :uuid, allow_nil?: false
      argument :role, :atom

      filter expr(
               user_id == ^arg(:user_id) and role == :observer and
                 ^arg(:role) in [:poc, :supporter]
             )
    end

    update :make_coordinator do
      description "Internal: makes a user who now holds a CNA role the coordinator of a case they observed."
      public? false
      accept []
      change set_attribute(:role, :coordinator)
    end

    action :claim_invites do
      description "Internal: turns the invites naming a freshly linked handle into assignments."

      argument :signal, Varsel.Accounts.Signals.IdentityLinked, allow_nil?: false

      run ClaimInvites
    end
  end

  policies do
    bypass AshOban.Checks.AshObanInteraction do
      authorize_if always()
    end

    # Assigned users may see who else works the case; POCs see everything.
    policy action_type(:read) do
      authorize_if expr(case.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # The invite claim runs as the user who just signed in. Their invite is
    # what granted them the case, so the signal is the permission.
    policy action(:claim_invites) do
      authorize_if signal_in(Signals, :identity_linked)
    end

    policy action(:enlist_pocs) do
      authorize_if actor_attribute_equals(:role, :poc)
    end

    # The signal names the user whose role changed, and the read narrows to
    # that user's observer rows.
    bypass action([:observed_by, :make_coordinator]) do
      authorize_if signal_in(Signals, :role_changed)
    end

    # A supporter reaches this only through `Varsel.Cases.Case`'s
    # `:grant_access`, whose own policy decides on the case row that they work
    # it. Asking here instead would be a filter check on a create, which the
    # row being inserted answers.
    policy action_type(:create) do
      authorize_if signal_in(Signals, :identity_linked)
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if accessing_from(Case, :assignments)
      authorize_if context_equals([:private, :granting_case_access?], true)
    end

    policy action_type(:destroy) do
      authorize_if actor_attribute_equals(:role, :poc)
    end

    policy action(:set_role) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {Varsel.Cases.Checks.WorksCase, calculation: :can_manage_people}
      authorize_if expr(case.can_manage_people(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "case"

    publish_all :create, [[:case_id]]
    publish_all :update, [[:case_id]]
    publish_all :destroy, [[:case_id]]
  end

  attributes do
    uuid_primary_key :id

    attribute :note, :string do
      description "Why this user was assigned (optional)."
      constraints max_length: 2_000
      public? true
    end

    attribute :role, Varsel.Cases.CaseRole do
      description "What the user is to the case."
      allow_nil? false
      default :observer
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

    belongs_to :user, User do
      allow_nil? false
      public? true
      attribute_writable? true
    end
  end

  signals_in do
    from Signals do
      on :identity_linked, :claim_invites

      on :role_changed, :make_coordinator,
        read_action: :observed_by,
        args: [:user_id, :role]
    end

    from Varsel.Cases.Signals do
      on :poc_acted, :enlist_pocs, batch?: true
    end
  end

  identities do
    identity :unique_case_user, [:case_id, :user_id]
  end
end
