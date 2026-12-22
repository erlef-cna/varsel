# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.CaseReference do
  @moduledoc """
  One stored reference of a case, rendered into `references[]`: a URL, the
  tags saying what it is, and the name the link is shown under.

  Only non-derivable references are stored: a vendor advisory the case is not
  linked to, extra advisories, version-scheme explainers, and so on. The
  linked GitHub advisory, the `cna.erlef.org` / `osv.dev` self-links and the
  commit links (repo + introducing and fixed commit SHAs) are appended at
  render time, named — stored rows win over derived ones on URL conflict.

  Ordering is meaningful (the vendor advisory comes first); `position` sorts
  the stored rows ahead of derived ones.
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

  # CVE 5.2 reference-tag vocabulary (tags/reference-tags.json), plus x_ custom tags.
  @reference_tags ~w(
    broken-link customer-entitlement exploit government-resource issue-tracking
    mailing-list mitigation not-applicable patch permissions-required
    media-coverage product related release-notes signature technical-description
    third-party-advisory vendor-advisory vdb-entry
  )

  @doc "The CVE 5.2 reference-tag vocabulary (custom tags carry an x_ prefix instead)."
  @spec standard_tags() :: [String.t()]
  def standard_tags, do: Enum.sort(@reference_tags)

  graphql do
    type :case_reference
  end

  postgres do
    table "case_references"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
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

      description "Adds a reference to a case."
      primary? true
      accept [:case_id | Proposable.fields(__MODULE__)]
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Edits a reference. Only allowed while the case is editable."
      primary? true
      accept Proposable.fields(__MODULE__)
      require_atomic? false
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Removes a reference from a case."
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

  validations do
    validate {Varsel.Cases.CaseReference.Validations.ValidTags, allowed: @reference_tags} do
      where action_is([:add, :edit, :apply_proposal, :apply_proposal_insert])
    end
  end

  attributes do
    uuid_primary_key :id

    attribute :url, Varsel.Types.URI do
      allow_nil? false
      public? true
    end

    attribute :name, :string do
      description "What the link is shown as, often the page's title. Left out, the URL stands."
      constraints max_length: 512, allow_empty?: false, trim?: true
      public? true
    end

    attribute :tags, {:array, :string} do
      description "CVE 5.2 reference tags (e.g. vendor-advisory, patch) or x_-prefixed custom tags."
      constraints max_length: 50, items: [max_length: 128]
      allow_nil? false
      default []
      public? true
    end

    attribute :position, :integer do
      description "Order within references[] (the vendor advisory comes first)."
      allow_nil? false
      default 0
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
  end

  identities do
    identity :unique_case_url, [:case_id, :url]
  end
end
