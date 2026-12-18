# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.SystemMessages.SystemMessage do
  @moduledoc """
  A markdown notice shown on every page during `shown_during`.

  Everyone, signed in or not, reads the messages whose window is open. A POC
  writes them and also sees the ones that have not started or have ended.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.SystemMessages,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Accounts.User
  alias Varsel.SystemMessages.SystemMessage.Kind

  graphql do
    type :system_message
  end

  postgres do
    table "system_messages"
    repo Varsel.Repo

    custom_indexes do
      index [:shown_during], using: "gist"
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

  actions do
    read :current do
      description "The messages whose window is open now, oldest start first."
      filter expr(showing)
      prepare build(sort: [shown_during: :asc, id: :asc])
    end

    read :list do
      description "Every message."
      primary? true
    end

    create :create do
      description "Writes a system message."
      primary? true
      accept [:body, :kind, :shown_during]
    end

    update :update do
      description "Changes a system message's text, kind or window."
      primary? true
      accept [:body, :kind, :shown_during]
    end

    destroy :destroy do
      description "Deletes a system message."
      primary? true
    end
  end

  policies do
    policy action(:list) do
      access_type :strict
      authorize_if actor_attribute_equals(:role, :poc)
    end

    policy action_type(:read) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(showing)
    end

    policy action_type([:create, :update, :destroy]) do
      access_type :strict
      authorize_if actor_attribute_equals(:role, :poc)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "system_message"

    publish_all :create, ["all"]
    publish_all :update, ["all"]
    publish_all :destroy, ["all"]
  end

  attributes do
    uuid_primary_key :id

    attribute :body, :string do
      description "The message, in markdown."
      allow_nil? false
      constraints max_length: 2_000
      public? true
    end

    attribute :kind, Kind do
      description "How urgent the message is."
      allow_nil? false
      default :info
      public? true
    end

    attribute :shown_during, Varsel.Types.DatetimeRange do
      description "When the message shows: from its lower bound, until before its upper bound."
      allow_nil? false
      public? true
    end

    timestamps()
  end

  calculations do
    # TODO: Use `range_contains(shown_during, now())` once Ash resolves its
    # point argument (https://github.com/ash-project/ash/pull/3232). Until
    # then the point is cast as a range and the read fails.
    calculate :showing, :boolean, expr(fragment("? @> now()", shown_during)) do
      description "Whether the message shows now."
    end
  end
end
