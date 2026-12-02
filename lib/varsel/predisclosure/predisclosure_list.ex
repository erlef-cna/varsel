# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.PredisclosureList do
  @moduledoc """
  A named group of users who see the cases a POC shares with it.

  A subscriber of a list that holds a case may read the case, comment on it
  and propose changes, as an assigned user without a role may. A POC adds the
  subscribers. A manual list gets its cases from a POC, a selector list from
  `Varsel.Predisclosure.Selector`. A case stays on a selector list once it
  joined.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Predisclosure,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Accounts.User
  alias Varsel.Cases.Case
  alias Varsel.Cases.Case.Tlp.Label
  alias Varsel.Predisclosure.ListMember
  alias Varsel.Predisclosure.ListSubscriber
  alias Varsel.Predisclosure.PredisclosureList.Changes.ScheduleCaseSync
  alias Varsel.Predisclosure.PredisclosureList.Kind
  alias Varsel.Predisclosure.PredisclosureList.Validations.HasPattern

  graphql do
    type :predisclosure_list
    attribute_types max_lead: :duration
    attribute_input_types max_lead: :duration
  end

  postgres do
    table "predisclosure_lists"
    repo Varsel.Repo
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

  actions do
    defaults [:read]

    read :list do
      description "Every pre-disclosure list the actor may see, by name."
      prepare build(sort: [name: :asc])
    end

    create :create do
      description "Creates a pre-disclosure list. Its kind cannot change later."
      primary? true
      accept [:name, :kind, :purl_patterns, :repo_url_patterns, :max_tlp, :max_lead]

      validate attribute_equals(:purl_patterns, []) do
        where attribute_equals(:kind, :manual)
        message "is only for selector lists"
      end

      validate attribute_equals(:repo_url_patterns, []) do
        where attribute_equals(:kind, :manual)
        message "is only for selector lists"
      end

      validate HasPattern do
        where attribute_equals(:kind, :selector)
      end

      change ScheduleCaseSync
    end

    update :rename do
      description "Renames a pre-disclosure list."
      primary? true
      accept [:name]
    end

    update :configure do
      description "Changes the patterns and limits of a selector list."
      accept [:purl_patterns, :repo_url_patterns, :max_tlp, :max_lead]
      require_atomic? false

      validate attribute_equals(:kind, :selector),
        message: "only a selector list has patterns and limits"

      validate HasPattern do
        where attribute_equals(:kind, :selector)
      end

      change ScheduleCaseSync
    end

    destroy :destroy do
      description "Deletes a pre-disclosure list. Its subscribers lose access to the cases it held."
      primary? true
    end
  end

  policies do
    # The selector sync reads the lists with no actor.
    bypass action_type(:read) do
      access_type :strict
      authorize_if AshOban.Checks.AshObanInteraction
    end

    # Lists are a POC's tool. Everyone else only gets the access they grant.
    policy action_type([:read, :create, :update, :destroy]) do
      access_type :strict
      authorize_if actor_attribute_equals(:role, :poc)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "predisclosure_list"

    publish_all :create, ["all"]
    publish_all :update, ["all"]
    publish_all :destroy, ["all"]
    publish_all :update, [[:id]]
  end

  attributes do
    uuid_primary_key :id

    attribute :name, :string do
      description "The name of the list, e.g. the group it stands for."
      allow_nil? false
      constraints max_length: 200
      public? true
    end

    attribute :kind, Kind do
      description "How the list gets its cases."
      allow_nil? false
      default :manual
      public? true
    end

    attribute :purl_patterns, {:array, :string} do
      description "Selector lists: package URL globs, e.g. pkg:hex/phoenix*. `*` matches any run of characters."
      allow_nil? false
      default []

      constraints items: [min_length: 1, max_length: 500, match: ~r/\Apkg:/],
                  nil_items?: false,
                  max_length: 100

      public? true
    end

    attribute :repo_url_patterns, {:array, :string} do
      description "Selector lists: repository URL globs, e.g. https://github.com/erlef/*."
      allow_nil? false
      default []

      constraints items: [min_length: 1, max_length: 500, match: ~r/\Ahttps:\/\//],
                  nil_items?: false,
                  max_length: 100

      public? true
    end

    attribute :max_tlp, Label do
      description "Selector lists: the most restricted TLP label a case may carry and still join."
      allow_nil? false
      default :green
      public? true
    end

    attribute :max_lead, :duration do
      description "Selector lists: how long before its planned disclosure a case may join. No limit when nil."
      constraints units: :day_time, signs: [:positive]
      public? true
    end

    timestamps()
  end

  relationships do
    has_many :subscribers, ListSubscriber do
      destination_attribute :list_id
      public? true
    end

    has_many :members, ListMember do
      destination_attribute :list_id
      public? true
    end

    many_to_many :cases, Case do
      through ListMember
      source_attribute_on_join_resource :list_id
      destination_attribute_on_join_resource :case_id
      public? true
    end

    many_to_many :users, User do
      through ListSubscriber
      source_attribute_on_join_resource :list_id
      destination_attribute_on_join_resource :user_id
      public? true
    end
  end

  aggregates do
    count :subscriber_count, :subscribers do
      description "How many users the list has."
      public? true
    end

    count :case_count, :members do
      description "How many cases the list holds."
      public? true
    end
  end

  identities do
    identity :unique_name, [:name]
  end
end
