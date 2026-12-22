# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseImpact do
  @moduledoc """
  A CAPEC impact classification of the case, rendered into `impacts[]`.

  References the locally synced CAPEC catalog (`Varsel.CAPEC.AttackPattern`).
  An entry may carry its own markdown description of the impact scenario;
  without one, the catalog name ("CAPEC-66 SQL Injection") is rendered in
  its place.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Cases.Changes.ApplyProposedField
  alias Varsel.Cases.Proposable
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc

  graphql do
    type :case_impact
  end

  postgres do
    table "case_impacts"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :attack_pattern
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    ignore_attributes [:inserted_at, :updated_at]
    only_when_changed? true
    store_action_name? true
    belongs_to_actor :user, Varsel.Accounts.User, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  actions do
    defaults [:read]

    create :add do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Classifies the case with a CAPEC attack pattern."
      primary? true
      accept [:case_id | Proposable.fields(__MODULE__)]
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Edits a CAPEC classification. Only allowed while the case is editable."
      primary? true
      accept Proposable.fields(__MODULE__)
      require_atomic? false
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Removes a CAPEC classification."
      primary? true
      require_atomic? false
      emit Signals, :proposal_target_destroyed, fields: [target_id: :id]
    end

    update :apply_proposal do
      description "Internal: applies one accepted proposal value to a single field."
      accept []
      require_atomic? false

      argument :field, :string, allow_nil?: false
      argument :value, :term
      argument :proposal_id, :uuid, allow_nil?: false
      change ApplyProposedField
    end

    create :apply_proposal_insert do
      description "Internal: creates the row proposed by an accepted :insert proposal."
      accept [:case_id | Proposable.fields(__MODULE__)]

      argument :proposal_id, :uuid, allow_nil?: false
    end

    destroy :apply_proposal_delete do
      description "Internal: removes the row targeted by an accepted :delete proposal."
      require_atomic? false

      argument :proposal_id, :uuid, allow_nil?: false

      emit Signals, :proposal_target_destroyed,
        fields: [target_id: :id],
        values: [driving_proposal_id: arg(:proposal_id)]
    end
  end

  policies do
    policy action_type(:read) do
      authorize_if AshOban.Checks.AshObanInteraction
      authorize_if expr(case.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # Writing a case's facts is editing the case, so it needs a role as
    # well as an assignment — an assigned collaborator proposes instead.
    policy action_type([:create, :update, :destroy]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {Varsel.Cases.Checks.WorksCase, calculation: :can_edit_content}

      authorize_if expr(
                     exists(
                       case,
                       can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    # Content freeze: child rows may only change while the parent case is
    # editable, or when a POC corrects an approved one.
    policy action_type([:create, :update, :destroy]) do
      authorize_if expr(exists(case, content_editable(actor_role: ^actor(:role))))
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

    attribute :description_md, :string do
      description """
      Markdown description of the impact scenario: what an attacker gains and
      who is affected in practice. Rendered as the entry's description; the
      catalog name stands in when nil. The schema caps the plain text at
      4096 characters.
      """

      constraints max_length: 4096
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

    belongs_to :attack_pattern, Varsel.CAPEC.AttackPattern do
      description "The CAPEC catalog entry (capec_id is the numeric CAPEC identifier)."
      allow_nil? false
      public? true
      attribute_type :integer
      source_attribute :capec_id
      destination_attribute :capec_id
      attribute_writable? true
    end
  end

  identities do
    identity :unique_case_capec, [:case_id, :capec_id]
  end
end
