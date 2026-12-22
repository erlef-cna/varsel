# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0
defmodule Varsel.Cases.AffectedPackage do
  @moduledoc """
  One *logical product* affected by the case's vulnerability (e.g. "Erlang/OTP"
  or "ash_authentication_phoenix").

  A logical product is published as one or more `affected[]` entries — one per
  distribution channel (`Varsel.Cases.PackageChannel`): a Hex package gets a
  registry entry plus a GitHub entry, OTP gets a `pkg:otp/<app>` entry plus the
  `erlang/otp` GitHub entry, and so on. The vulnerability boundary *facts*
  (introduced/fixed commits or explicit version boundaries) live on
  `Varsel.Cases.VersionEvent` rows and are expanded to version ranges at render
  time by `Varsel.Cases.Derivation`.

  Well-known products are added through the specialized `add_otp` /
  `add_elixir` / `add_gleam` actions, which prefill the package constants and
  expand applications/commits into channels and version events from
  `Varsel.Cases.AffectedPackage.Preset`.

  `derivation_cache` holds the most recent derivation result purely for fast
  previews and diffing; publishing always recomputes it.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [AshOban, AshPaperTrail.Resource, AshGraphql.Resource],
    notifiers: [Ash.Notifier.PubSub]

  alias Varsel.Cases.AffectedPackage.Changes.AddRepositoryChannel
  alias Varsel.Cases.AffectedPackage.Changes.Derive
  alias Varsel.Cases.AffectedPackage.Changes.FromPreset
  alias Varsel.Cases.AffectedPackage.DefaultStatus
  alias Varsel.Cases.AffectedPackage.DerivationState
  alias Varsel.Cases.AffectedPackage.Preset
  alias Varsel.Cases.AffectedPackage.ProgramFile
  alias Varsel.Cases.Changes.ApplyProposedField
  alias Varsel.Cases.Changes.QueuePredisclosureSync
  alias Varsel.Cases.Checks.WorksCase
  alias Varsel.Cases.Proposable
  alias Varsel.Cases.RowOrder
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc

  # Long enough to fold a run of edits, such as an accepted proposal batch,
  # into one derivation. The trigger job stays unique while it waits.
  @derive_debounce_seconds 5

  graphql do
    type :case_affected_package
  end

  postgres do
    table "case_affected_packages"
    repo Varsel.Repo

    references do
      reference :case, on_delete: :delete
    end

    # The migration generator cannot express GENERATED ALWAYS.
    migration_ignore_attributes [:search_vector]

    custom_statements do
      # `english` matches the query's own config. A vector built under another
      # config never matches, because the stemmer rewrites the query's lexemes
      # but not the stored ones.
      statement :add_search_vector do
        up """
        ALTER TABLE case_affected_packages ADD COLUMN search_vector tsvector GENERATED ALWAYS AS (
          to_tsvector('english', coalesce(product, '') || ' ' || coalesce(vendor, ''))
        ) STORED
        """

        down "ALTER TABLE case_affected_packages DROP COLUMN IF EXISTS search_vector"
      end

      statement :add_search_vector_gin_index do
        up "CREATE INDEX case_affected_packages_search_vector_gin ON case_affected_packages USING GIN (search_vector)"
        down "DROP INDEX IF EXISTS case_affected_packages_search_vector_gin"
      end
    end
  end

  oban do
    triggers do
      trigger :derive do
        action :derive

        where expr(
                derivation_state in [:never, :outdated] and
                  case.state in [:submitted, :triage, :draft, :review, :approved, :published]
              )

        worker_module_name Varsel.Cases.AffectedPackage.DeriveWorker
        scheduler_module_name Varsel.Cases.AffectedPackage.DeriveScheduler
        queue :derivation
        max_attempts 3
        scheduler_cron "*/15 * * * *"

        # A running derivation does not count: it may have read the facts
        # before the newest write.
        worker_opts unique: [
                      period: :infinity,
                      states: [:available, :scheduled, :retryable],
                      keys: [:primary_key]
                    ]

        # Ash.Actions.Read.Relationships carries only context[:shared] into a
        # related query, not context[:private].
        shared_context [:ash_oban?]
      end
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    ignore_attributes [:derivation_cache, :derivation_cached_at, :inserted_at, :updated_at]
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

      description """
      Adds a logical product to a case. A `repo_url` additionally gets the
      repository its own distribution channel (pkg:github/... or pkg:generic),
      so the source is published alongside the registries.
      """

      primary? true
      accept [:case_id | Proposable.fields(__MODULE__)]
      change AddRepositoryChannel
    end

    create :add_otp do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Adds Erlang/OTP as an affected product: prefills vendor/product/repo/CPE
      as the published records spell them, creates one pkg:otp/<application>
      channel per affected OTP application and version boundary facts from the
      given commits. When vulnerable code moved between applications over time,
      bound the former application's channel with channel-scoped explicit
      version events afterwards.
      """

      accept [:case_id, :program_files, :default_status]

      argument :applications, {:array, :string} do
        description ~s{Affected OTP applications (e.g. ["ssh"]); one pkg:otp channel each.}
        allow_nil? false
        constraints min_length: 1, items: [allow_empty?: false]
      end

      argument :introduced_commit, :string do
        description "Full SHA of the commit introducing the vulnerability."
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        description "Full SHAs of the fix commits, one per patched release branch."
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      change {FromPreset, preset: :otp}
    end

    create :add_elixir do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Adds Elixir as an affected product: prefills vendor/product/repo as the
      published records spell them, creates one pkg:otp/<application> channel
      per affected Elixir application (elixir, eex, ex_unit, iex, logger, mix)
      and version boundary facts from the given commits.
      """

      accept [:case_id, :program_files, :default_status]

      argument :applications, {:array, :string} do
        description ~s{Affected Elixir applications (e.g. ["elixir"] or ["mix"]).}
        allow_nil? false
        constraints min_length: 1, items: [allow_empty?: false]
      end

      argument :introduced_commit, :string do
        description "Full SHA of the commit introducing the vulnerability."
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        description "Full SHAs of the fix commits, one per patched release branch."
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      change {FromPreset, preset: :elixir}
    end

    create :add_gleam do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Adds Gleam as an affected product: prefills vendor/product/repo/CPE as
      the published records spell them, creates the pkg:software-id/gleam.run/gleam
      channel plus the ghcr.io OCI image channel (with its tag flavors) and
      version boundary facts from the given commits.
      """

      accept [:case_id, :program_files, :default_status]

      argument :introduced_commit, :string do
        description "Full SHA of the commit introducing the vulnerability."
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        description "Full SHAs of the fix commits, one per patched release branch."
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      change {FromPreset, preset: :gleam}
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Edits a logical product. Only allowed while the case is editable."
      primary? true
      accept Proposable.fields(__MODULE__)
      require_atomic? false
    end

    destroy :remove do
      emit Signals, :poc_acted,
        fields: [:case_id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Removes a logical product (with all its channels and version events) from a case."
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

      # Channels and version events authored inline on the package proposal:
      # created against the new package once it exists (see InsertChildren).
      argument :channels, {:array, :map}, default: []
      argument :version_events, {:array, :map}, default: []
      argument :proposal_id, :uuid, allow_nil?: false
      change Varsel.Cases.AffectedPackage.Changes.InsertChildren
    end

    create :apply_proposal_insert_otp do
      description "Internal: creates the Erlang/OTP package proposed by an accepted preset :insert proposal."
      accept [:case_id, :program_files, :default_status]

      argument :applications, {:array, :string} do
        allow_nil? false
        constraints min_length: 1, items: [allow_empty?: false]
      end

      argument :introduced_commit, :string do
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      argument :proposal_id, :uuid, allow_nil?: false
      change {FromPreset, preset: :otp}
    end

    create :apply_proposal_insert_elixir do
      description "Internal: creates the Elixir package proposed by an accepted preset :insert proposal."
      accept [:case_id, :program_files, :default_status]

      argument :applications, {:array, :string} do
        allow_nil? false
        constraints min_length: 1, items: [allow_empty?: false]
      end

      argument :introduced_commit, :string do
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      argument :proposal_id, :uuid, allow_nil?: false
      change {FromPreset, preset: :elixir}
    end

    create :apply_proposal_insert_gleam do
      description "Internal: creates the Gleam package proposed by an accepted preset :insert proposal."
      accept [:case_id, :program_files, :default_status]

      argument :introduced_commit, :string do
        constraints match: Preset.commit_sha_regex()
      end

      argument :fixed_commits, {:array, :string} do
        default []
        constraints items: [match: Preset.commit_sha_regex()]
      end

      argument :proposal_id, :uuid, allow_nil?: false
      change {FromPreset, preset: :gleam}
    end

    destroy :apply_proposal_delete do
      description "Internal: removes the row targeted by an accepted :delete proposal."
      require_atomic? false

      argument :proposal_id, :uuid, allow_nil?: false

      emit Signals, :proposal_target_destroyed,
        fields: [target_id: :id],
        values: [driving_proposal_id: arg(:proposal_id)]
    end

    update :derive do
      description "Internal: derives the package from its current facts and caches the result for previews."
      accept []
      require_atomic? false
      change Derive
    end

    update :note_facts_changed do
      description "Internal: records that a channel or boundary fact of the package changed."
      accept []
      change set_attribute(:updated_at, &DateTime.utc_now/0)
    end
  end

  policies do
    bypass AshOban.Checks.AshObanInteraction do
      authorize_if always()
    end

    policy action_type(:read) do
      authorize_if expr(case.can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # A repository URL reaches git egress only once a POC or an assigned
    # supporter wrote or accepted it. A maintainer or coordinator proposes a
    # package with a URL of their choice, and adds one whose URL a preset fixes.
    policy action(:add) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless actor_attribute_equals(:role, :supporter)

      authorize_if expr(
                     exists(
                       case,
                       can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    policy action([
             :add_otp,
             :add_elixir,
             :add_gleam,
             :apply_proposal_insert_otp,
             :apply_proposal_insert_elixir,
             :apply_proposal_insert_gleam
           ]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_edit_content}

      authorize_if expr(
                     exists(
                       case,
                       can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    # Run in bulk as a nested step of a write on the case, with no row data
    # for a strict check to find the case by. The stamp or the signal names
    # the step, and the row decides on the actor.
    policy action([:derive, :note_facts_changed]) do
      authorize_if actor_attribute_equals(:role, :poc)

      authorize_if expr(
                     exists(
                       case,
                       can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    policy action([
             :edit,
             :apply_proposal,
             :apply_proposal_insert,
             :remove,
             :apply_proposal_delete
           ]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_edit_content}

      authorize_if expr(
                     ^actor(:role) == :supporter and
                       exists(
                         case,
                         can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role))
                       )
                   )

      forbid_if changing_attributes([:repo_url])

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

    policy action([:edit, :apply_proposal]) do
      authorize_if expr(exists(case, content_editable(actor_role: ^actor(:role))))
    end

    policy action(:derive) do
      authorize_if context_equals([:private, :refresh_derivation?], true)
    end

    policy action(:note_facts_changed) do
      authorize_if signal_in(Signals, :package_facts_changed)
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
    change run_oban_trigger(:derive, schedule_in: @derive_debounce_seconds),
      on: [:create, :update],
      where: [negate(action_is(:derive))]

    change QueuePredisclosureSync, on: [:create]

    change QueuePredisclosureSync,
      on: [:update],
      where: [action_is([:edit, :apply_proposal])]
  end

  attributes do
    uuid_primary_key :id

    attribute :search_vector, Varsel.Types.TSVector do
      writable? false
      public? false
      generated? true
      select_by_default? false
    end

    attribute :vendor, :string do
      description ~s{Rendered as affected[].vendor (e.g. "Erlang", "ash-project").}
      constraints max_length: 512
      allow_nil? false
      public? true
    end

    attribute :product, :string do
      description ~s{Rendered as affected[].product (e.g. "OTP", "ash_authentication_phoenix").}
      constraints max_length: 512
      allow_nil? false
      public? true
    end

    attribute :repo_url, Varsel.Types.URI do
      description "Source repository URL (affected[].repo), https:// only. Nil for hosted services."
      public? true
      constraints schemes: ["https"], absolute: true, public_host: true
    end

    attribute :cpe, :string do
      constraints max_length: 2048

      description """
      CPE 2.3 base string (affected[].cpes). Defaults to
      cpe:2.3:a:<vendor>:<product>:*:*:*:*:*:*:*:* at render time when nil.
      """

      public? true
    end

    attribute :program_files, {:array, ProgramFile} do
      constraints max_length: 500

      description """
      Affected source files with the modules/routines each contributes
      (affected[].programFiles/modules/programRoutines). Paths are
      repository-root-relative; channels with a subpath render only the files
      under it (paths relative to it), the git entry renders all of them
      under their full paths.
      """

      allow_nil? false
      default []
      public? true
    end

    attribute :platforms, {:array, :string} do
      description "Affected platforms (affected[].platforms). Rarely used."
      constraints max_length: 100, items: [max_length: 1024]
      allow_nil? false
      default []
      public? true
    end

    attribute :allow_unreleased_fix, :boolean do
      description """
      Escape hatch: allow publishing while a fixed commit has no containing
      release yet (the fix boundary renders as open-ended).
      """

      allow_nil? false
      default false
      public? true
    end

    attribute :allow_unreleased_intro, :boolean do
      description """
      Escape hatch: allow publishing while an introducing commit has no
      containing release (e.g. a repository without release tags).
      """

      allow_nil? false
      default false
      public? true
    end

    attribute :repo_unreachable, :boolean do
      description """
      Escape hatch: the source repository no longer answers (deleted or taken
      private). Version ranges derive from explicit version boundaries alone,
      and the commit links the record derives carry the `broken-link` tag.
      """

      allow_nil? false
      default false
      public? true
    end

    attribute :default_status, DefaultStatus do
      description """
      What the record claims about versions its ranges do not list — rendered
      as affected[].defaultStatus. `:unaffected` asserts every unlisted version
      is known safe; `:unknown` claims nothing about versions predating the
      introducing commit (history the repository does not capture, or code
      never audited that far back); `:affected` inverts the record, listing the
      fixed spans and calling everything else vulnerable.
      """

      allow_nil? false
      default :unaffected
      public? true
    end

    attribute :include_prereleases, :boolean do
      description """
      Whether pre-release tags (rc/alpha/beta) bound the derived version ranges.
      True for the semver ecosystem (GHSAs cover RCs); false for OTP, which does
      not report pre-releases.
      """

      allow_nil? false
      default true
      public? true
    end

    # Computed by the application from the repository it cloned.
    # credo:disable-for-next-line Varsel.Credo.Check.UnboundedAttribute
    attribute :derivation_cache, :map do
      description "Latest derivation result (per-channel version ranges). Never authoritative."
    end

    # Microsecond precision to match the timestamps() columns, so staleness
    # comparisons against version-event/channel updated_at are exact.
    attribute :derivation_cached_at, :utc_datetime_usec

    timestamps()
  end

  relationships do
    belongs_to :case, Varsel.Cases.Case do
      allow_nil? false
      public? true
      attribute_writable? true
    end

    has_many :channels, Varsel.Cases.PackageChannel do
      public? true
      sort repository: :asc, purl_order: :asc, domain_order: :asc, inserted_at: :asc, id: :asc
    end

    has_many :version_events, Varsel.Cases.VersionEvent do
      public? true

      sort fixed: :asc,
           reference_order: :asc,
           package_channel_id: :asc_nils_first,
           inserted_at: :asc,
           id: :asc
    end
  end

  signals_in do
    from Signals do
      on :package_facts_changed, :note_facts_changed, get_by: [id: :affected_package_id]
    end
  end

  calculations do
    # Explicit collations, so the database orders packages the way `sort/1`
    # does whatever the server's locale.
    calculate :vendor_order, :string, expr(fragment("lower(?) COLLATE \"C\"", vendor))
    calculate :product_order, :string, expr(fragment("lower(?) COLLATE \"C\"", product))
    calculate :repo_url_order, :string, expr(fragment("(?)::text COLLATE \"C\"", repo_url))

    calculate :matches_query,
              :boolean,
              expr(
                fragment("? @@ websearch_to_tsquery('english', ?)", search_vector, ^arg(:query)) or
                  contains(string_downcase(product), ^arg(:query)) or
                  contains(string_downcase(vendor), ^arg(:query))
              ) do
      description "Whether the package's name matches a search term."
      public? false

      argument :query, :string do
        allow_nil? false
      end
    end

    calculate :normalized_repo_url,
              :ci_string,
              expr(fragment("regexp_replace(?, ?, '')", repo_url, "(\\.git)?/*$")) do
      description """
      `repo_url` with its case, trailing slashes and `.git` suffix normalized
      away, so the same repository compares equal however it was written.
      """
    end

    calculate :facts_changed_at,
              :utc_datetime_usec,
              expr(
                fragment(
                  "GREATEST(?, ?, ?)",
                  updated_at,
                  channels_changed_at,
                  version_events_changed_at
                )
              ) do
      description """
      When this product last changed in any way derivation reads: its own
      fields, its channels, or its boundary facts. `GREATEST` ignores nulls, so
      a product with no children compares on its own timestamp.
      """
    end

    calculate :derivation_state,
              DerivationState,
              expr(
                cond do
                  is_nil(derivation_cached_at) ->
                    :never

                  derivation_cached_at < facts_changed_at ->
                    :outdated

                  derivation_cached_at <
                      fragment(
                        # `interval '? hours'` cannot take a parameter — the quotes
                        # make it a literal — so the span is multiplied instead.
                        "now() - (interval '1 hour' * ?)",
                        ^DerivationState.ageing_after_hours()
                      ) ->
                    :ageing

                  true ->
                    :current
                end
              ) do
      description """
      What the cached derivation is worth right now — whether the ranges it
      holds can be believed at all. See `Varsel.Cases.AffectedPackage.DerivationState`.
      """

      public? true
    end
  end

  aggregates do
    max :channels_changed_at, :channels, :updated_at do
      description "When any of this product's channels last changed."
    end

    max :version_events_changed_at, :version_events, :updated_at do
      description "When any of this product's boundary facts last changed."
    end
  end

  @doc """
  Orders packages as a case lists them: by vendor and product (without case),
  then repository URL, then creation.
  """
  @spec sort([t]) :: [t] when t: map()
  def sort(packages) do
    Enum.sort_by(packages, fn package ->
      {RowOrder.ci(package.vendor), RowOrder.ci(package.product), RowOrder.text(package.repo_url),
       RowOrder.time(package.inserted_at), package.id}
    end)
  end
end
