# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.PackageChannel do
  @moduledoc """
  One distribution channel of a `Varsel.Cases.AffectedPackage` — rendered as
  exactly one `affected[]` entry in the CNA container.

  A channel is one of two `kind`s:

  * `:package` — identified by a Package URL, authored as its parts (`purl_type`
    + `namespace` / `name` / `qualifiers` / `subpath`). Any purl type works:
    the type is an open string, and `Varsel.Cases.PackageChannel.PurlType`
    supplies the conventions of the ones we know without restricting the rest.
    The source repository is a channel like any other (`pkg:github/...`, or
    `pkg:generic` for an unregistered forge), derived from the package's
    `repo_url` when it is added.
  * `:service` — a running service with no package to download, identified by
    the `domain` it answers on and versioned by date.

  Version boundaries come from the package's `Varsel.Cases.VersionEvent` facts,
  resolved per channel by `Varsel.Cases.Derivation` and written in the
  channel's `version_type` vocabulary.

  ## Escape hatches

  * `versions_override` — replaces the *derived* `versions[]` array wholesale
    with raw CVE-schema version objects, when derivation cannot express the
    real range structure.
  * `entry_override` — RFC 7396 JSON Merge Patch applied to this channel's
    fully rendered `affected[]` entry (add/replace/remove any key).
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Cases.Changes.ApplyProposedField
  alias Varsel.Cases.PackageChannel.Calculations.Purl, as: PurlCalculation
  alias Varsel.Cases.PackageChannel.Kind
  alias Varsel.Cases.PackageChannel.PurlType
  alias Varsel.Cases.PackageChannel.Validations.ConsistentIdentity
  alias Varsel.Cases.PackageChannel.Validations.ConsistentWithPackage
  alias Varsel.Cases.PackageChannel.VersionType
  alias Varsel.Cases.Proposable
  alias Varsel.Cases.RowOrder
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc

  graphql do
    type :case_package_channel
  end

  postgres do
    table "case_package_channels"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
      reference :affected_package, on_delete: :delete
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

      primary? true
      description "Adds a distribution channel to a logical product."
      accept [:case_id, :affected_package_id | Proposable.fields(__MODULE__)]
      validate ConsistentWithPackage

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      primary? true
      description "Edits a channel. Only allowed while the case is editable."
      accept Proposable.fields(__MODULE__)
      require_atomic? false
      validate ConsistentWithPackage

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      primary? true
      description "Removes a channel from a logical product."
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
      validate ConsistentWithPackage
      change ApplyProposedField

      emit Signals, :package_facts_changed, fields: [affected_package_id: :affected_package_id]
    end

    create :apply_proposal_insert do
      description "Internal: creates the row proposed by an accepted :insert proposal."
      accept [:case_id, :affected_package_id | Proposable.fields(__MODULE__)]

      argument :proposal_id, :uuid, allow_nil?: false
      validate ConsistentWithPackage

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

  changes do
    change Varsel.Cases.Changes.QueuePredisclosureSync, on: [:create, :update]
  end

  validations do
    validate ConsistentIdentity, on: [:create, :update]
  end

  attributes do
    uuid_primary_key :id

    attribute :kind, Kind do
      description """
      Whether this channel distributes a package (purl-identified) or is a
      running service (domain-identified, versioned by date).
      """

      allow_nil? false
      default :package
      public? true
    end

    attribute :purl_type, PurlType do
      description """
      Package URL type, e.g. "hex", "npm", "oci", "otp", "github", "cargo".
      Any purl type is accepted; the well-known ones additionally supply a
      collectionURL and a default versionType. Nil for :service channels.
      """

      public? true
    end

    attribute :namespace, :string do
      constraints max_length: 255

      description """
      The purl namespace, e.g. "gleam.run" (software-id), "erlang" (github) or an npm
      scope. Nil for unnamespaced ecosystems like hex.
      """

      public? true
    end

    attribute :name, :string do
      constraints max_length: 255

      description """
      The purl name, e.g. "ash_authentication_phoenix" (hex), "stdlib" (otp),
      "otp" (github). Required for :package channels.
      """

      public? true
    end

    attribute :domain, :string do
      constraints max_length: 253

      description """
      The domain a :service channel answers on, e.g. "hex.pm". Identifies the
      service in place of a purl; nil for :package channels.
      """

      public? true
    end

    attribute :qualifiers, Varsel.Types.Map do
      constraints max_encoded_size: 16_384

      description """
      Purl qualifiers rendered into the packageURL, e.g.
      %{"repository_url" => "ghcr.io/gleam-lang/gleam"} for oci, or vcs_url on the
      repository channel of a forge with no purl type of its own.
      """

      allow_nil? false
      default %{}
      public? true
    end

    attribute :subpath, :string do
      constraints max_length: 1024

      description """
      Repository-root-relative directory this channel distributes, e.g.
      "lib/ssh" for pkg:otp/ssh or "erts" for pkg:otp/erts. The rendered
      entry's programFiles (and the modules/routines they contribute) are
      scoped to files under it, paths relative to it. Nil distributes the
      whole repository.
      """

      public? true
    end

    attribute :version_type, VersionType do
      description """
      Vocabulary the derived version bounds are written in. Nil takes the purl
      type's default (hex/npm semver, otp otp, oci other, github/generic git);
      :service channels are always date.
      """

      public? true
    end

    attribute :tag_prefix, :string do
      constraints max_length: 100

      description """
      String prepended to every derived version, e.g. "v" for `v1.2.3` tags.
      Nil or empty for bare versions. On the repository channel it names the
      package's tags instead: only the tags that start with it count, read as
      the version after it, e.g. "ueberauth_apple-v" in a monorepo.
      """

      public? true
    end

    attribute :tag_suffixes, {:array, :string} do
      constraints max_length: 100, items: [max_length: 100]

      description """
      Flavor suffixes appended to every derived version (e.g. ["elixir",
      "erlang", "node"] for an image published once per runtime); the derived
      range repeats once per flavor. A "-" entry is the bare version, so a
      channel publishing both 1.2.3 and 1.2.3-special uses ["-", "special"].
      Empty renders the version alone.
      """

      allow_nil? false
      default []
      public? true
    end

    attribute :versions_override, Varsel.Types.JsonObjectList do
      constraints max_encoded_size: 262_144

      description """
      Escape hatch: raw CVE-schema version objects replacing the derived
      versions[] array for this channel.
      """

      public? true
    end

    attribute :entry_override, Varsel.Types.Map do
      constraints max_encoded_size: 262_144

      description """
      Escape hatch: RFC 7396 JSON Merge Patch over this channel's rendered
      affected[] entry.
      """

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

    has_many :version_events, Varsel.Cases.VersionEvent do
      public? true
      destination_attribute :package_channel_id
    end
  end

  calculations do
    calculate :purl, :string, PurlCalculation do
      description """
      The composed Package URL of this channel, e.g.
      "pkg:hex/ash_authentication_phoenix" or
      "pkg:oci/gleam?repository_url=ghcr.io/gleam-lang/gleam". Nil for :service
      channels, which have a domain rather than a purl.
      """

      public? true
    end

    calculate :repository,
              :boolean,
              expr(
                if is_nil(version_type) do
                  not is_nil(purl_type) and purl_type in ^PurlType.git_types()
                else
                  version_type == :git
                end
              ) do
      description "Whether this channel is a source repository, versioned by its commits."
    end

    # Explicit collations, so the database orders channels the way `sort/1`
    # does whatever the server's locale.
    calculate :purl_order,
              :string,
              expr(
                fragment(
                  "NULLIF(concat_ws('/', ?, ?, ?), '') COLLATE \"C\"",
                  purl_type,
                  namespace,
                  name
                )
              )

    calculate :domain_order, :string, expr(fragment("(?) COLLATE \"C\"", domain))
  end

  identities do
    identity :unique_channel, [:affected_package_id, :purl_type, :namespace, :name, :domain], nils_distinct?: false
  end

  @doc """
  Orders a package's channels as its entries publish: registries and services
  by purl (services, which have none, by domain after them), the source
  repository last, then creation.
  """
  @spec sort([t]) :: [t] when t: map()
  def sort(channels) do
    Enum.sort_by(channels, fn channel ->
      {repository?(channel), purl_order(channel), RowOrder.text(channel.domain), RowOrder.time(channel.inserted_at),
       channel.id}
    end)
  end

  defp repository?(%{version_type: :git}), do: true

  defp repository?(%{version_type: nil, purl_type: purl_type}), do: purl_type in PurlType.git_types()

  defp repository?(_channel), do: false

  defp purl_order(channel) do
    case Enum.reject([channel.purl_type, channel.namespace, channel.name], &(&1 in [nil, ""])) do
      [] -> RowOrder.text(nil)
      parts -> RowOrder.text(Enum.join(parts, "/"))
    end
  end
end
