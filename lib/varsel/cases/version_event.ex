# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.VersionEvent do
  @moduledoc """
  One vulnerability boundary *fact* for a logical product: where the
  vulnerability was introduced or fixed.

  The preferred fact is a `commit_sha`; `Varsel.Cases.Derivation` resolves it
  per distribution channel into version boundaries (tags containing the
  commit, OTP application versions, enumerated registry versions). An explicit
  `version` is used where commits don't apply — a date boundary on a hosted
  service, an OCI tag, or a release predating the repository. When both are
  set, `:git` channels use the commit and all other channels use the version.

  Multiple `:fixed` events represent backports: one fix boundary per release
  branch, rendered as `changes[]` chains in the CNA container. A fixed commit
  without any containing release tag is a first-class "fix not yet released"
  state — publish blocks on it unless the package sets `allow_unreleased_fix`
  or the channel overrides its versions.

  `package_channel_id` is nil for facts that apply to every channel of the
  package; set, it scopes the fact to one channel (e.g. date boundaries on a
  `:hosted` channel) and to the channels whose versions derive from it (see
  `Varsel.Cases.Derivation.Resolver`).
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
  alias Varsel.Cases.RowOrder
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc
  alias Varsel.Cases.VersionEvent.Event
  alias Varsel.Cases.VersionEvent.Validations.ConsistentBoundary

  graphql do
    type :case_version_event
  end

  postgres do
    table "case_version_events"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :affected_package, on_delete: :delete
      reference :package_channel, on_delete: :delete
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
    read :read do
      description "Lists boundary facts."
      primary? true
    end

    create :add do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Records a vulnerability boundary fact for a logical product."
      primary? true
      accept [:case_id, :affected_package_id, :package_channel_id | Proposable.fields(__MODULE__)]
      validate ConsistentBoundary

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Edits a boundary fact. Only allowed while the case is editable."
      primary? true
      accept Proposable.fields(__MODULE__)
      require_atomic? false
      validate ConsistentBoundary

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Removes a boundary fact."
      primary? true
      require_atomic? false
      emit Signals, :proposal_target_destroyed, fields: [target_id: :id]

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    update :apply_proposal do
      description "Internal: applies one accepted proposal value to a single field."
      accept []
      require_atomic? false

      argument :field, :string, allow_nil?: false
      argument :value, :term
      argument :proposal_id, :uuid, allow_nil?: false
      validate ConsistentBoundary
      change ApplyProposedField

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    create :apply_proposal_insert do
      description "Internal: creates the row proposed by an accepted :insert proposal."
      accept [:case_id, :affected_package_id, :package_channel_id | Proposable.fields(__MODULE__)]

      argument :proposal_id, :uuid, allow_nil?: false
      validate ConsistentBoundary

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    destroy :apply_proposal_delete do
      description "Internal: removes the row targeted by an accepted :delete proposal."
      require_atomic? false

      argument :proposal_id, :uuid, allow_nil?: false

      emit Signals, :proposal_target_destroyed,
        fields: [target_id: :id],
        values: [driving_proposal_id: arg(:proposal_id)]

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end
  end

  policies do
    policy action_type(:read) do
      # The `:derive` trigger loads a package's facts with no actor.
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

    attribute :event, Event do
      allow_nil? false
      public? true
    end

    attribute :commit_sha, :string do
      description "Full 40-character commit SHA of the boundary commit."
      constraints match: ~r/^[0-9a-f]{40}$/, max_length: 40
      public? true
    end

    attribute :version, :string do
      description "Explicit version boundary for channels where commits don't apply."
      constraints max_length: 1024
      public? true
    end

    attribute :note, :string do
      description "Context for reviewers (which release branch, why this boundary)."
      constraints max_length: 2_000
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

    belongs_to :affected_package, Varsel.Cases.AffectedPackage do
      allow_nil? false
      public? true
      attribute_writable? true
    end

    belongs_to :package_channel, Varsel.Cases.PackageChannel do
      description "Scopes the fact to one channel; nil applies to all channels."
      allow_nil? true
      public? true
      attribute_writable? true
    end
  end

  calculations do
    calculate :fixed, :boolean, expr(event == :fixed) do
      description "Whether this fact is a fix rather than an introduction."
    end

    # An explicit collation, so the database orders facts the way `sort/1`
    # does whatever the server's locale.
    calculate :reference_order,
              :string,
              expr(fragment("coalesce(?, ?) COLLATE \"C\"", commit_sha, version))
  end

  @doc """
  Orders a package's boundary facts: introductions before fixes, then by
  commit or version, then the facts for every channel before the ones scoped
  to a channel, then creation.
  """
  @spec sort([t]) :: [t] when t: map()
  def sort(events) do
    Enum.sort_by(events, fn event ->
      {event.event == :fixed, RowOrder.text(event.commit_sha || event.version), scope(event.package_channel_id),
       RowOrder.time(event.inserted_at), event.id}
    end)
  end

  defp scope(nil), do: {false, ""}
  defp scope(channel_id), do: {true, channel_id}
end
