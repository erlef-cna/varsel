# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseWeakness do
  @moduledoc """
  A CWE classification of the case, rendered into `problemTypes[]`.

  References the locally synced CWE catalog (`Varsel.CWE.Weakness`); the
  human-readable description ("CWE-79 Improper Neutralization of ...") is
  derived from the catalog at render time, so it can never drift.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc

  graphql do
    type :case_weakness
  end

  postgres do
    table "case_weaknesses"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :weakness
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

      description "Classifies the case with a CWE."
      primary? true
      accept [:case_id, :cwe_id]
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Removes a CWE classification."
      primary? true
      require_atomic? false
      emit Signals, :proposal_target_destroyed, fields: [target_id: :id]
    end

    create :apply_proposal_insert do
      description "Internal: creates the row proposed by an accepted :insert proposal."
      accept [:case_id, :cwe_id]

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
    policy action_type([:create, :destroy]) do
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
    policy action_type([:create, :destroy]) do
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

    timestamps()
  end

  relationships do
    belongs_to :case, Varsel.Cases.Case do
      allow_nil? false
      public? true
      attribute_writable? true
    end

    belongs_to :weakness, Varsel.CWE.Weakness do
      description "The CWE catalog entry (cwe_id is the numeric CWE identifier)."
      allow_nil? false
      public? true
      attribute_type :integer
      source_attribute :cwe_id
      destination_attribute :cwe_id
      attribute_writable? true
    end
  end

  identities do
    identity :unique_case_cwe, [:case_id, :cwe_id]
  end
end
