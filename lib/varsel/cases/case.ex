# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case do
  @moduledoc """
  The structured, editorial representation of one vulnerability from intake to
  publication — everything needed to render a full CVE JSON 5.2 CNA container.

  A case stores *facts* (markdown prose, CVSS vectors per scenario, affected packages with
  their distribution channels and version boundary events, references, credits,
  CWE/CAPEC classifications). Derived data — version ranges deduced from commit
  SHAs, enumerated versions, `cpeApplicability` — is computed at render time by
  `Varsel.Cases.Derivation` / `Varsel.Cases.Render`, never stored.

  `Varsel.CVE.CveRecord` stays the MITRE-facing shell: a case renders to a CNA
  container and hands it to the existing publish machinery.

  A case about a vulnerability in code that a package vendors from a project
  outside this CNA's scope links the CVE that the project's CNA assigned
  (`link_upstream_cve`), because the CNA Operational Rules forbid this CNA to
  assign one. Such a case renders the same container as this CNA's
  ADP container in the upstream CVE's record. Publishing puts it into the
  stored record and writes nothing to MITRE.

  ## State machine

  ```mermaid
  stateDiagram-v2
    [*] --> submitted : report submitted
    submitted --> triage : triage (POC / assigned supporter)
    submitted --> draft : accept (POC / assigned supporter)
    triage --> draft : accept (POC / assigned supporter)
    submitted --> closed : reject (POC / assigned supporter) / withdraw (reporter)
    triage --> closed : reject (POC / assigned supporter) / withdraw (reporter)
    submitted --> merged : merge (POC / assigned supporter)
    triage --> merged : merge (POC / assigned supporter)
    [*] --> draft : open
    draft --> review : request_review
    review --> draft : request_changes
    review --> approved : approve (POC)
    approved --> publishing : publish (POC)
    publishing --> published : mark_published (system)
    review --> draft : reopen
    approved --> draft : reopen
    published --> draft : reopen (amendment)
    draft --> closed : close
    review --> closed : close
  ```

  A submitted report opens a case in `:submitted`. Until a POC or an assigned
  supporter accepts it, nothing about it leaves for GitHub or MITRE, and no
  CVE ID is assigned.

  Content (case fields and all child rows) is editable in `:submitted`,
  `:triage`, `:draft` and `:review`, and in `:approved` by a POC — enforced by the content-freeze
  policy on `:edit` / `:apply_proposal`, with the `:version` optimistic lock
  rejecting writes from stale snapshots. Amending a published case means
  reopening it; the next publish pushes a MITRE update. A POC pushes a fresh
  render of unchanged content with `:republish`, which keeps the case
  `:published`.

  ## Escape hatch

  `cna_override` is an RFC 7396 JSON Merge Patch applied to the fully rendered
  CNA container as the last render step, for truly non-standard records.
  Narrower overrides live on `Varsel.Cases.PackageChannel`.
  """

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Cases,
    authorizers: [Ash.Policy.Authorizer],
    data_layer: AshPostgres.DataLayer,
    extensions: [
      AshStateMachine,
      AshOban,
      AshPaperTrail.Resource,
      AshGraphql.Resource,
      AshRateLimiter
    ],
    notifiers: [Ash.Notifier.PubSub]

  alias AshOban.Checks.AshObanInteraction
  alias Varsel.Cases.AffectedPackage.DerivationState
  alias Varsel.Cases.Case.Changes.InheritFromSource
  alias Varsel.Cases.Case.Changes.OpenFromGitHubAdvisory
  alias Varsel.Cases.Case.Changes.PublishToCveRecord
  alias Varsel.Cases.Case.Changes.RateLimitReports
  alias Varsel.Cases.Case.Changes.TakeReport
  alias Varsel.Cases.Case.Discovery
  alias Varsel.Cases.Case.State
  alias Varsel.Cases.Case.TimelineEntry
  alias Varsel.Cases.Case.Tlp
  alias Varsel.Cases.CaseMetric
  alias Varsel.Cases.Changes.AssignOpener
  alias Varsel.Cases.Checks.WorksCase
  alias Varsel.Cases.Signals
  alias Varsel.Cases.Validations.ActedByPoc
  alias Varsel.Cases.Validations.AdvisoryIsFree
  alias Varsel.Cases.Validations.AdvisoryUrl
  alias Varsel.Cases.Validations.CveIdAssignable
  alias Varsel.Cases.VulnerabilityReport
  alias Varsel.Predisclosure.ListMember
  alias Varsel.Predisclosure.PredisclosureList
  alias Varsel.Types.TSVector

  @content_fields [
    :title,
    :description_md,
    :workarounds_md,
    :configurations_md,
    :solutions_md,
    :technical_analysis_md,
    :proof_of_concept_md,
    :discovery,
    :tlp,
    :planned_disclosure_at,
    :date_public,
    :timeline,
    :internal_notes,
    :cna_override
  ]

  graphql do
    type :case
  end

  field_policies do
    field_policy_bypass :*, AshObanInteraction do
      authorize_if always()
    end

    field_policy [:record_drift, :drift_checked_at] do
      authorize_if actor_attribute_equals(:role, :poc)
    end

    field_policy :* do
      authorize_if always()
    end
  end

  postgres do
    table "cases"
    repo Varsel.Repo

    references do
      reference :cve_record, on_delete: :nilify
      reference :merged_into, on_delete: :nilify
    end

    # The migration generator cannot express GENERATED ALWAYS.
    migration_ignore_attributes [:search_vector]

    custom_statements do
      # Weights rank a title hit above a body hit. The id is in the vector
      # because a pasted URL is how a case gets shared.
      #
      # The id is indexed twice, both under the query's own config. A segment
      # like `30e75d15` parses as scientific notation, which splits the lexeme
      # and leaves the whole id unmatchable; the hyphen-split copy is what
      # makes one segment findable on its own.
      statement :add_search_vector do
        up """
        ALTER TABLE cases ADD COLUMN search_vector tsvector GENERATED ALWAYS AS (
          setweight(to_tsvector('english', id::text), 'A') ||
          setweight(to_tsvector('english', replace(id::text, '-', ' ')), 'A') ||
          setweight(to_tsvector('english', coalesce(title, '')), 'A') ||
          setweight(to_tsvector('english', coalesce(description_md, '')), 'B') ||
          setweight(to_tsvector('english', coalesce(technical_analysis_md, '')), 'C') ||
          setweight(to_tsvector('english', coalesce(workarounds_md, '')), 'C') ||
          setweight(to_tsvector('english', coalesce(solutions_md, '')), 'C')
        ) STORED
        """

        down "ALTER TABLE cases DROP COLUMN IF EXISTS search_vector"
      end

      statement :add_search_vector_gin_index do
        up "CREATE INDEX cases_search_vector_gin ON cases USING GIN (search_vector)"
        down "DROP INDEX IF EXISTS cases_search_vector_gin"
      end

      # Postgres concatenates two tsvectors but ships no aggregate over a set
      # of them.
      statement :tsvector_concat_agg do
        up """
        CREATE AGGREGATE tsvector_concat_agg(tsvector) (
          SFUNC = tsvector_concat,
          STYPE = tsvector
        )
        """

        down "DROP AGGREGATE IF EXISTS tsvector_concat_agg(tsvector)"
      end
    end
  end

  state_machine do
    initial_states [:submitted, :triage, :draft]
    default_initial_state :draft

    transitions do
      transition :triage, from: :submitted, to: :triage
      transition :accept, from: [:submitted, :triage], to: :draft
      transition :reject, from: [:submitted, :triage], to: :closed
      transition :withdraw, from: [:submitted, :triage], to: :closed
      transition :merge, from: [:submitted, :triage], to: :merged
      transition :request_review, from: :draft, to: :review
      transition :request_changes, from: :review, to: :draft
      transition :approve, from: :review, to: :approved
      transition :publish, from: :approved, to: :publishing
      transition :mark_published, from: :publishing, to: :published
      transition :reopen, from: [:review, :approved, :published], to: :draft
      transition :close, from: [:draft, :review], to: :closed
    end
  end

  oban do
    triggers do
      # Safety net for the publish handoff. The :cve_record_published listener
      # runs :mark_published once the record is published; the scheduler
      # catches a case that job could not finish.
      trigger :mark_published do
        action :mark_published
        where expr(state == :publishing and cve_record.state == :published)
        worker_module_name Varsel.Cases.Case.MarkPublishedWorker
        scheduler_module_name Varsel.Cases.Case.MarkPublishedScheduler
        queue :cve_publishing
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end

      trigger :check_drift do
        action :check_drift

        where expr(
                state == :published and
                  (is_nil(drift_checked_at) or
                     cond do
                       published_at > ago(30, :day) -> drift_checked_at < ago(1, :day)
                       published_at > ago(365, :day) -> drift_checked_at < ago(7, :day)
                       true -> drift_checked_at < ago(30, :day)
                     end)
              )

        worker_module_name Varsel.Cases.Case.CheckDriftWorker
        scheduler_module_name Varsel.Cases.Case.CheckDriftScheduler
        queue :record_drift
        max_attempts 3
        scheduler_cron "0 3 * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]

        # Ash.Actions.Read.Relationships carries only context[:shared] into a
        # related query, and the render reads the case's children.
        shared_context [:ash_oban?]
      end

      trigger :sync_predisclosure_lists do
        action :sync_predisclosure_lists

        where expr(
                state in [:submitted, :triage, :draft, :review, :approved] and
                  is_nil(published_at)
              )

        worker_module_name Varsel.Cases.Case.SyncPredisclosureListsWorker
        scheduler_module_name Varsel.Cases.Case.SyncPredisclosureListsScheduler
        queue :predisclosure
        max_attempts 3
        scheduler_cron "0 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]

        # Ash.Actions.Read.Relationships carries only context[:shared] into a
        # related query, and the sync reads the case's packages and lists.
        shared_context [:ash_oban?]
      end

      trigger :remind_disclosure_overdue do
        action :remind_disclosure_overdue

        where expr(
                state in [:submitted, :triage, :draft, :review, :approved] and
                  is_nil(published_at) and
                  planned_disclosure_at < ago(8, :hour) and
                  (is_nil(disclosure_reminded_for) or
                     disclosure_reminded_for != planned_disclosure_at)
              )

        worker_module_name Varsel.Cases.Case.RemindDisclosureOverdueWorker
        scheduler_module_name Varsel.Cases.Case.RemindDisclosureOverdueScheduler
        queue :case_reminders
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    reference_source? false
    # `state` is a custom Ash.Type.Enum; store it as its own version column
    # rather than serializing it into the `changes` map (which AshPaperTrail
    # cannot do for enum types).
    attributes_as_attributes [:state]

    ignore_attributes [
      :inserted_at,
      :updated_at,
      :version,
      :record_drift,
      :drift_checked_at,
      :disclosure_reminded_for
    ]

    only_when_changed? true
    store_action_name? true
    belongs_to_actor :user, Varsel.Accounts.User, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  rate_limit do
    backend Varsel.Hammer
  end

  # `:absorb_merged` is reached only by the `:case_merged` listener.
  # credo:disable-for-next-line AshCredo.Check.Design.MissingCodeInterface
  actions do
    defaults [:read]

    read :publishing do
      description "Cases waiting for their CVE record to reach MITRE."
      filter expr(state == :publishing)
      pagination keyset?: true, required?: false
    end

    read :list_cases do
      description "Lists cases in every state, most recently updated first."
      prepare build(sort: [updated_at: :desc])

      pagination offset?: true,
                 keyset?: true,
                 countable: :by_default,
                 default_limit: 25,
                 required?: false
    end

    read :merge_targets do
      description "Lists the open cases the actor may merge the given case into, most recently updated first."

      argument :case_id, :uuid do
        allow_nil? false
        description "The case to merge."
      end

      filter expr(
               id != ^arg(:case_id) and state not in [:closed, :merged] and
                 can_triage(actor_id: ^actor(:id), actor_role: ^actor(:role))
             )

      prepare build(sort: [updated_at: :desc])
    end

    read :list_drifted do
      description "Lists published cases whose current render differs from their published records or can no longer be published."
      filter expr(state == :published and record_drift in [:drifted, :blocked, :failed])
      prepare build(sort: [drift_checked_at: :desc])

      pagination offset?: true,
                 keyset?: true,
                 countable: :by_default,
                 default_limit: 25,
                 required?: false
    end

    create :open do
      description "Opens a new case in the :draft state, assigned to whoever opened it."
      # Opening an empty case is how a case normally starts; :adopt_cve_record
      # is the narrower path for a record that already exists elsewhere.
      primary? true
      accept @content_fields

      argument :assignments, {:array, :map} do
        public? false
      end

      change AssignOpener
      change manage_relationship(:assignments, type: :create)
    end

    create :adopt_cve_record do
      description """
      Opens a draft case around an existing CVE record — one created by hand or
      in the legacy management system — filling it in from the record's
      published CNA container. See `Varsel.Cases.Case.Import` for what a
      container can and cannot be read back into.
      """

      accept []

      argument :cve_record_id, :uuid do
        allow_nil? false
        description "The existing CVE record to manage as a case. It must not already have one."
      end

      argument :assignments, {:array, :map} do
        public? false
      end

      validate Varsel.Cases.Validations.CveRecordAdoptable

      change AssignOpener
      change manage_relationship(:assignments, type: :create)
      change Varsel.Cases.Case.Changes.AdoptCveRecord
    end

    create :open_from_github_advisory do
      description """
      Opens a draft case from a GitHub security advisory, filled in from what
      the advisory states: title, description, CVSS v4 vector, publication
      date, CWEs, credits by GitHub login, and each affected package with its
      distribution channel and no version boundaries. The advisory is linked
      and leads the rendered references. See
      `Varsel.Cases.GitHubAdvisory.Import`.

      The advisory is read as the caller, so a draft has to be one they can
      see on GitHub. A global database entry needs no GitHub account.
      """

      accept []

      argument :advisory_url, :string do
        allow_nil? false
        description "The advisory's URL on GitHub, or its GHSA id."
      end

      argument :assignments, {:array, :map} do
        public? false
      end

      validate AdvisoryIsFree

      change AssignOpener
      change manage_relationship(:assignments, type: :create)
      change OpenFromGitHubAdvisory
    end

    create :open_from_github_advisory_attested do
      description """
      Internal: opens a case from the advisory a POC read on GitHub
      themselves, as they posted it back for a
      `Varsel.Cases.GitHubManualRequest`.
      """

      accept []

      argument :advisory, :map, allow_nil?: false

      argument :assignments, {:array, :map} do
        public? false
      end

      change AssignOpener
      change manage_relationship(:assignments, type: :create)
      change OpenFromGitHubAdvisory
    end

    create :submit_from_github_advisory do
      description """
      A repository's maintainer submits the GitHub security advisory they hold
      on it, which opens a case in :submitted that they are assigned to. The
      case takes the advisory's title and is linked to it. Nothing else of the
      advisory is written to the case. Only a repository advisory is taken.

      The advisory is read with the credential `Varsel.GitHub.Credentials`
      gives the caller on the repository, so the EEF CNA app must be
      installed there. A caller without a POC role reads with their own
      token, so the app must also reach their login.
      Reporters without a role are rate limited to 25 submissions per day,
      counted together with `:submit_report`.
      """

      accept []

      argument :advisory_url, :string do
        allow_nil? false
        description "The advisory's URL on its repository's GitHub security page."
      end

      argument :assignments, {:array, :map} do
        public? false
      end

      validate {AdvisoryUrl, repository?: true}
      validate AdvisoryIsFree

      change set_attribute(:state, :submitted)
      change RateLimitReports
      change {AssignOpener, note: "Submitted the advisory as a maintainer"}
      change manage_relationship(:assignments, type: :create)
      change {OpenFromGitHubAdvisory, content?: false}

      emit Signals, :report_submitted, fields: [case_id: :id], values: [actor_id: actor(:id)]
    end

    update :edit do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Edits case content. Only allowed while the case is in :draft or :review."
      primary? true
      accept @content_fields
      require_atomic? false

      emit Signals, :planned_disclosure_changed,
        fields: [case_id: :id],
        where: [changing(:planned_disclosure_at)]
    end

    update :apply_proposal do
      description """
      Internal: applies one accepted proposal value to a single case field.
      Invoked from Varsel.Cases.Proposal's accept action with the accepting
      user as actor, so the paper trail attributes the write to the approver.
      """

      accept []
      require_atomic? false

      argument :field, :string, allow_nil?: false
      argument :value, :term
      argument :proposal_id, :uuid, allow_nil?: false

      change Varsel.Cases.Changes.ApplyProposedField

      emit Signals, :planned_disclosure_changed,
        fields: [case_id: :id],
        where: [changing(:planned_disclosure_at)]
    end

    update :refresh_derivation do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Recomputes and caches the derived version data (SHA → version ranges) of every *accepted* affected package now. Derivation also runs on its own a few seconds after an affected package, channel or boundary fact changes. Run this to get current ranges at once: after accepting affected-package changes and before rendering the preview. The preview reads the cache and does not recompute it. A case with no accepted affected_package has nothing to derive."
      accept []
      require_atomic? false

      argument :refresh, :boolean do
        default false
        allow_nil? false

        description "Fetch the current state of each package repository before deriving, so tags pushed upstream since the last scan are seen. Set this when the repository may have changed: checking whether a pending fix has been released, or deriving right after a release."
      end

      change Varsel.Cases.Case.Changes.RefreshDerivation
    end

    update :check_drift do
      description "Oban worker action: renders a published case with fresh derivations and records how it compares to the published records."
      accept []
      require_atomic? false
      change Varsel.Cases.Case.Changes.CheckDrift

      emit Signals, :record_drifted,
        dynamic?: true,
        description: "When the check finds the case out of sync and the previous check found it in sync or had not run."
    end

    update :set_predisclosure_lists do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      POC chooses the manual pre-disclosure lists the case is on. The
      subscribers of those lists may read the case, comment on it and propose
      changes. A manual list left out loses its access to the case. Selector
      lists take their cases on their own and stay as they are.
      """

      accept []
      require_atomic? false

      argument :list_ids, {:array, :uuid} do
        description "Every manual list the case is to be on. An empty list takes the case off all of them."
        allow_nil? false
      end

      validate Varsel.Cases.Case.Validations.ManualListsOnly
      change manage_relationship(:list_ids, :manual_predisclosure_lists, type: :append_and_remove)
    end

    update :sync_predisclosure_lists do
      description "Oban worker action: puts the case on every selector list that takes it now."
      accept []
      require_atomic? false
      change Varsel.Cases.Case.Changes.SyncPredisclosureLists
    end

    update :remind_disclosure_overdue do
      description "Oban worker action: reminds the people on a case that its planned disclosure date passed more than 8 hours ago."
      accept []
      require_atomic? false
      change atomic_update(:disclosure_reminded_for, expr(planned_disclosure_at))

      emit Signals, :disclosure_overdue, fields: [case_id: :id]
    end

    update :recheck_drift do
      description "Queues a drift check of a published case now, whenever its last one ran."
      accept []
      change set_attribute(:drift_checked_at, nil)
      change run_oban_trigger(:check_drift)
    end

    action :recheck_published_drift, Varsel.Types.OkResult do
      description "Queues a drift check of every published case now, whenever its last one ran."
      run Varsel.Cases.Case.Actions.RecheckPublishedDrift
    end

    update :grant_access do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Puts someone on the case by their provider handle, whether or not they
      have an account here yet: an assignment when the handle is one we hold an
      identity for, an invite waiting for them when it is not. Which one the
      caller gets back is the only difference they see — they asked to give a
      person access, not to look up who exists.

      An invite emails the person once per case, at the public address on
      their GitHub profile or the primary address hex.pm holds. Without the
      hex.pm lookup, the public address on the hex.pm profile stands in. The
      email names the case only by a sign-in link.
      """

      accept []
      require_atomic? false

      argument :strategy, Varsel.Cases.CaseInvite.Strategy, allow_nil?: false
      argument :username, :string, allow_nil?: false

      argument :email, :string do
        description """
        The address to email when the provider lists none for the account.
        Refused when the provider lists a different one. Give only an address
        you found at a trusted source for this person.
        """
      end

      argument :skip_email, :boolean do
        default false

        description """
        Send no invite email. Accepted only when the provider lists no
        address for the account. Use it when no trusted address for the
        person can be found.
        """
      end

      argument :email_optional, :boolean do
        default false

        description """
        Invite without an email when the provider lists no address for the
        account. An address the provider lists is emailed as usual. Use it
        for a person who already sees the case's matter elsewhere, such as
        on the linked GitHub advisory.
        """
      end

      argument :role, Varsel.Cases.CaseRole do
        default :observer

        description """
        The person's role on the case: `maintainer` for someone who maintains
        an affected package, `observer` for a reporter or anyone else the case
        keeps informed, `coordinator` for a POC or supporter. A maintainer's
        invite email tells them the CNA may publish without a fix after 14 days
        with no response. A POC or supporter given `observer` becomes a
        coordinator.
        """
      end

      change Varsel.Cases.Case.Changes.GrantAccess
    end

    update :report_to_github do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Reports the case to the maintainers of `owner/repo` as a private
      vulnerability report on GitHub, as the caller, with what the case
      states and the description written for them. A private report carries
      no credits, because GitHub refuses them there. Push the credits after
      the report. A caller who administers the repository opens a draft
      advisory in their name instead, as GitHub requires. The draft carries
      the credits. The advisory GitHub opens becomes the case's linked advisory,
      so the case must not be linked yet.
      """

      accept []
      require_atomic? false

      argument :owner, :string do
        allow_nil? false
        description "The owner of the repository on GitHub."
      end

      argument :repo, :string do
        allow_nil? false
        description "The name of the repository on GitHub."
      end

      argument :description, :string do
        allow_nil? false
        constraints max_length: 65_535
        description "The advisory text for the maintainers."
      end

      metadata :github_report, :atom do
        constraints one_of: [:report, :draft]
        description "Whether GitHub took a private report or the caller opened a draft advisory."
      end

      change Varsel.Cases.Case.Changes.ReportToGitHub
    end

    update :request_review do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "Marks a drafted case ready for POC review."
      accept []
      change transition_state(:review)

      emit Signals, :review_requested,
        fields: [case_id: :id],
        values: [actor_id: actor(:id)]
    end

    update :request_changes do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "POC sends a case in review back to drafting."
      accept []
      change transition_state(:draft)
    end

    update :approve do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "POC signs off on the case content; the case is frozen until published or reopened."
      accept []
      change transition_state(:approved)
    end

    update :assign_cve_id do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Assigns a CVE ID to the case, taking a reserved record out of the open
      pool (or linking the given one). No state transition; allowed any time
      before the case is published.
      """

      accept []
      require_atomic? false

      argument :cve_record_id, :uuid do
        description "A specific reserved CVE record to assign. Defaults to the lowest free ID of the current year."
      end

      validate CveIdAssignable
      change Varsel.Cases.Case.Changes.AssignCveRecord
    end

    update :link_upstream_cve do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Links the case to a CVE ID that another CNA assigned, for an issue this
      CNA must not assign a CVE for. Publishing the case then publishes an
      enrichment of that CVE, not a CVE of its own. Takes the place of
      assign_cve_id.
      """

      accept []
      require_atomic? false

      argument :cve_id, :string do
        allow_nil? false
        description "The upstream CVE ID, e.g. CVE-2026-111497."
      end

      validate CveIdAssignable
      change Varsel.Cases.Case.Changes.LinkUpstreamCve
    end

    update :publish do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Renders the case to a CNA container, validates it, and hands it to the
      CVE record publish machinery (request_publish for a first publish,
      update for an amendment). The case tracks the handoff as :publishing
      until the record reaches MITRE.
      """

      accept []
      require_atomic? false

      change transition_state(:publishing)
      change Varsel.Cases.Case.Changes.DefaultDatePublic
      change PublishToCveRecord
      change set_attribute(:record_drift, nil)
      change set_attribute(:drift_checked_at, nil)
    end

    update :republish do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Pushes a fresh render of a published case to its CVE record, without
      reopening it. The case stays :published. Refused when the render matches
      what is published.
      """

      accept []
      require_atomic? false

      change {PublishToCveRecord, require_change?: true}
      change set_attribute(:record_drift, nil)
      change set_attribute(:drift_checked_at, nil)
    end

    update :mark_published do
      description "System action: marks the case published once its CVE record reached MITRE."
      accept []
      require_atomic? false

      change transition_state(:published)
      change Varsel.Cases.Case.Changes.StampPublishedAt
      change set_attribute(:tlp, %Tlp{label: :clear})

      emit Signals, :case_published,
        fields: [case_id: :id],
        values: [actor_id: actor(:id)]
    end

    update :reopen do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Reopens a case for editing. Reopening a published case starts an
      amendment: the next publish pushes an update to MITRE.
      """

      accept []
      change transition_state(:draft)
    end

    update :close do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      Terminally closes a case that will not (or no longer) result in a
      published CVE. A drafted CVE ID returns to the pool, unless the caller
      rejects it at MITRE (reject_cve_id: true). An upstream CVE whose
      enrichment was never published is unlinked, and cannot be rejected. A
      published record stays linked to the case.
      """

      accept [:closed_reason]
      require_atomic? false

      argument :reject_cve_id, :boolean, default: false

      change transition_state(:closed)
      change Varsel.Cases.Case.Changes.HandleCveRecordOnClose

      emit Signals, :case_closed, fields: [case_id: :id]
    end

    action :report_limit_reached, :boolean do
      description """
      Whether the caller has used up the rate limit that `:submit_report`
      and `:submit_from_github_advisory` share. Asking counts no hit
      against it.
      """

      run Varsel.Cases.Case.Actions.ReportLimitReached
    end

    create :submit_report do
      description """
      A signed-in reporter submits a vulnerability report, which opens a case
      in :submitted that they are assigned to. The report is free-form:
      either arbitrary `report_json`, or a free-text `report_body` stored as
      `%{"report" => body}`. A GitHub advisory the reporter names is kept in
      the report as `"github_advisory"`, for the CNA to link. The reporter must
      confirm both that the report
      matches the CVE criteria and that the vulnerability is in scope for
      the CNA. These are submission-time affirmations, validated but not
      stored. Reporters without a role are rate limited to 25 submissions per
      day. The report may carry files.
      """

      accept []

      argument :summary, :string do
        allow_nil? false
        description "Human-readable summary of the report. It titles the case."
      end

      argument :report_json, :map do
        description "The free-form report payload. Arbitrary JSON."
      end

      argument :report_body, :string do
        description "Free-text report body, used when no structured report_json is provided."
        constraints allow_empty?: true, trim?: false, max_length: 200_000
      end

      argument :advisory_url, :string do
        description "The GitHub advisory the vulnerability already has, by URL or GHSA id."
      end

      argument :confirms_criteria, :boolean, allow_nil?: false
      argument :confirms_in_scope, :boolean, allow_nil?: false

      argument :attachments, {:array, Varsel.Cases.Attachment.Upload} do
        description "Files to attach to the report. Each holds at most 1 MiB, all together at most 8 MiB."
        default []
        constraints max_length: 10
      end

      argument :report, :map, public?: false
      argument :assignments, {:array, :map}, public?: false

      validate AdvisoryUrl
      validate Varsel.Cases.Attachment.Validations.TotalSize

      validate argument_equals(:confirms_criteria, true) do
        message "You must confirm the report matches the CVE criteria."
      end

      validate argument_equals(:confirms_in_scope, true) do
        message "You must confirm the vulnerability is in scope for the CNA."
      end

      change set_attribute(:state, :submitted)
      change RateLimitReports
      change TakeReport
      change AssignOpener
      change manage_relationship(:report, :vulnerability_reports, type: :create)
      change manage_relationship(:assignments, type: :create)

      emit Signals, :report_submitted, fields: [case_id: :id], values: [actor_id: actor(:id)]
    end

    create :submit_report_from_hex do
      description """
      hex.pm's package reporting submits a report on a reporter's behalf
      rather than as them, which opens a case in :submitted. The sender
      proved it was hex.pm with a service token. The reporter and the
      maintainers hex.pm named are on the case at once, by their hex.pm
      handles. The submission fails as a whole when one of them cannot be
      given access.
      """

      accept []

      argument :summary, :string, allow_nil?: false
      argument :report_json, :map, allow_nil?: false
      argument :reporter_username, :string, allow_nil?: false

      argument :reporter_email, :string do
        description "The address hex.pm holds for the reporter."
      end

      argument :maintainers, {:array, :map} do
        description "The package's maintainers as hex.pm named them: `username` and `email`."
        allow_nil? false
      end

      argument :report, :map, public?: false
      argument :people, {:array, :map}, public?: false
      argument :assignments, {:array, :map}, public?: false
      argument :invites, {:array, :map}, public?: false

      change set_attribute(:state, :submitted)
      change TakeReport
      change Varsel.Cases.Case.Changes.AdmitNamedPeople
      change manage_relationship(:report, :vulnerability_reports, type: :create)
      change manage_relationship(:assignments, type: :create)
      change manage_relationship(:invites, type: :create)

      emit Signals, :report_submitted, fields: [case_id: :id], values: [actor_id: actor(:id)]
    end

    create :split do
      description """
      Opens a further case from the reports of an existing one, for a report
      that holds more than one finding. The new case cites the same reports,
      starts in :triage, and gives access to everyone on the source case.
      """

      accept [:title]

      argument :source_case_id, :uuid do
        allow_nil? false
        description "The case whose reports hold the finding to split out."
      end

      argument :reports, {:array, :struct},
        public?: false,
        constraints: [items: [instance_of: VulnerabilityReport]]

      argument :assignments, {:array, :map}, public?: false
      argument :invites, {:array, :map}, public?: false

      change set_attribute(:state, :triage)
      change {InheritFromSource, open_source?: true}
      change manage_relationship(:reports, :vulnerability_reports, type: :append)
      change manage_relationship(:assignments, type: :create)
      change manage_relationship(:invites, type: :create)
    end

    update :triage do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "POC marks a submitted case as under triage."
      accept []
      change transition_state(:triage)
    end

    update :accept do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description "POC takes the case on. It moves to :draft, and its content opens for editing."
      accept []
      change transition_state(:draft)
      change set_attribute(:accepted_at, &DateTime.utc_now/0)
    end

    update :reject do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      POC declines a case that is not accepted yet, optionally recording why.
      Its open invites are withdrawn.
      """

      accept [:closed_reason]
      change transition_state(:closed)

      emit Signals, :case_closed, fields: [case_id: :id]
    end

    update :withdraw do
      description """
      The reporter retracts their report before the CNA accepted it. The case
      closes, its closed reason records the withdrawal, and its open invites
      are withdrawn.
      """

      accept []

      change set_attribute(:closed_reason, "Withdrawn by the reporter.")
      change transition_state(:closed)

      emit Signals, :case_closed, fields: [case_id: :id]
    end

    update :merge do
      emit Signals, :poc_acted,
        fields: [case_id: :id],
        values: [user_id: actor(:id)],
        where: [ActedByPoc]

      description """
      A POC, or a supporter assigned to both cases, folds a case that is not
      accepted yet into another case that covers the same finding. The other
      case then cites this case's reports and gives access to everyone on
      this case. This case ends as :merged and points at the other case, and
      its own invites are withdrawn.
      """

      accept []
      require_atomic? false

      argument :into_case_id, :uuid do
        allow_nil? false
        description "The case that takes over this case's reports."
      end

      change Varsel.Cases.Case.Changes.Merge
      change transition_state(:merged)

      # The other case takes over before this case's invites are withdrawn.
      emit Signals, :case_merged, fields: [case_id: :id, into_case_id: :merged_into_id]
      emit Signals, :case_closed, fields: [case_id: :id]
    end

    update :absorb_merged do
      description """
      Internal: takes over the reports and people of a case merged into this
      one. Reached only through the `:case_merged` signal.
      """

      accept []
      require_atomic? false

      argument :source_case_id, :uuid, allow_nil?: false

      argument :reports, {:array, :struct},
        public?: false,
        constraints: [items: [instance_of: VulnerabilityReport]]

      argument :assignments, {:array, :map}, public?: false
      argument :invites, {:array, :map}, public?: false

      change InheritFromSource
      change manage_relationship(:reports, :vulnerability_reports, type: :append)
      change manage_relationship(:assignments, type: :create)
      change manage_relationship(:invites, type: :create)
    end
  end

  policies do
    # Pre-flight visibility only (`Ash.can?`): at runtime this passes and the
    # `transition_state` validation stays the enforcement.
    policy action_type(:update) do
      authorize_if AshStateMachine.Checks.ValidNextState
    end

    bypass AshObanInteraction do
      authorize_if always()
    end

    # Nothing about a case is public: a read needs someone to be asking, and
    # the read policy below then narrows to what that someone may see. Scoped
    # to reads so an action no policy names is forbidden by default rather than
    # granted to any signed-in user. Which cases they may see cannot be decided
    # here — `relates_to_actor_via` is a filter, and a strict policy has no row
    # to filter yet — so this gate only asks that someone is signed in.
    policy action_type(:read) do
      access_type :strict
      forbid_if actor_absent()
      authorize_if always()
    end

    policy action_type(:read) do
      authorize_if expr(can_read(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # `WorksCase` refuses everyone else before the action's hooks run.
    policy action([:edit, :apply_proposal, :refresh_derivation]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_edit_content}
      authorize_if expr(can_edit_content(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # Requesting review and reopening move a case between drafting and review,
    # which is work rather than a CNA decision.
    policy action([:request_review, :reopen]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_progress}
      authorize_if expr(can_progress(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    policy action([:edit, :apply_proposal, :report_to_github]) do
      authorize_if expr(content_editable(actor_role: ^actor(:role)))
    end

    # A case holds one advisory.
    policy action(:report_to_github) do
      authorize_if expr(not exists(github_advisory_link, true))
    end

    # Supporters open their own cases; POCs open any.
    policy action([:open, :open_from_github_advisory]) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if actor_attribute_equals(:role, :supporter)
    end

    # Stamped by `Varsel.Cases.GitHubManualRequest.Changes.RecordAnswer`, which
    # records an answer only for the holder of the request's one-time token.
    policy action(:open_from_github_advisory_attested) do
      forbid_unless context_equals([:private, :github_manual_answer?], true)
      authorize_if actor_attribute_equals(:role, :poc)
    end

    # An assigned supporter takes the *next free* ID of the year; naming the
    # record — a withheld ID, or one out of sequence — stays a POC decision.
    # The forbid sits after the POC check, which short-circuits it, so it only
    # ever judges everyone else.
    policy action(:assign_cve_id) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_if expr(not is_nil(^arg(:cve_record_id)))
      forbid_unless actor_attribute_equals(:role, :supporter)
      authorize_if expr(can_take_cve_id(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # The rest of the lifecycle — approving and publishing above all — is the
    # CNA's own responsibility and stays with POCs.
    policy action([
             :adopt_cve_record,
             :set_predisclosure_lists,
             :link_upstream_cve,
             :request_changes,
             :approve,
             :publish,
             :republish
           ]) do
      authorize_if actor_attribute_equals(:role, :poc)
    end

    # An assigned supporter closes a case and returns its drafted ID to the
    # pool. Rejecting the ID at MITRE as the case closes stays a POC decision.
    # The forbid sits after the POC check, so it only judges everyone else.
    policy action(:close) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_if expr(^arg(:reject_cve_id) == true)
      forbid_unless actor_attribute_equals(:role, :supporter)
      authorize_if expr(can_close(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    policy action(:grant_access) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_manage_people}
      authorize_if expr(can_manage_people(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    policy action(:report_to_github) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless {WorksCase, calculation: :can_manage_advisory}
      authorize_if expr(can_manage_advisory(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # Whether the CNA takes a reported case on is a CNA decision.
    policy action([:triage, :accept, :reject, :merge]) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless actor_attribute_equals(:role, :supporter)
      authorize_if expr(can_triage(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # The new case has no assignments to ask about yet, so the source case
    # answers.
    policy action(:split) do
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless actor_attribute_equals(:role, :supporter)

      authorize_if expr(
                     exists(
                       Varsel.Cases.Case,
                       id == ^arg(:source_case_id) and
                         can_triage(actor_id: ^actor(:id), actor_role: ^actor(:role))
                     )
                   )
    end

    # The merge's own policy decided on the merged case alone. This row is the
    # case that takes over, and the listener runs as the merge's actor.
    policy action(:absorb_merged) do
      forbid_unless signal_in(Signals, :case_merged)
      authorize_if actor_attribute_equals(:role, :poc)
      forbid_unless actor_attribute_equals(:role, :supporter)
      authorize_if expr(can_triage(actor_id: ^actor(:id), actor_role: ^actor(:role)))
    end

    # Withdrawal belongs to the reporter alone. A POC rejects instead.
    policy action(:withdraw) do
      authorize_if relates_to_actor_via([:vulnerability_reports, :reporter])
    end

    # Any signed-in user may report a vulnerability, and is recorded as the
    # reporter. Submitting an advisory needs no role either: GitHub decides
    # whether the caller's own token may read it.
    policy action([:submit_report, :submit_from_github_advisory]) do
      authorize_if actor_present()
    end

    policy action(:report_limit_reached) do
      access_type :strict
      authorize_if actor_present()
    end

    # hex.pm submits as itself rather than as the reporter. Only
    # `VarselWeb.Plugs.HexServiceAuth` builds that actor, and only after
    # verifying the service token.
    policy action(:submit_report_from_hex) do
      authorize_if actor_attribute_equals(:system, :hexpm_intake)
    end

    # Before acceptance the CNA has not taken the case on. What leaves for
    # GitHub or MITRE waits for that decision.
    policy action([:report_to_github, :assign_cve_id, :link_upstream_cve]) do
      authorize_if expr(state not in [:submitted, :triage, :merged])
    end

    policy action(:grant_access) do
      authorize_if expr(state != :merged)
    end

    # :mark_published, :check_drift, :remind_disclosure_overdue and
    # :sync_predisclosure_lists run only through the AshOban bypass above.
    policy action([
             :mark_published,
             :check_drift,
             :remind_disclosure_overdue,
             :sync_predisclosure_lists
           ]) do
      forbid_if always()
    end

    policy action([:list_drifted, :recheck_drift, :recheck_published_drift]) do
      access_type :strict
      authorize_if actor_attribute_equals(:role, :poc)
    end

    policy action([:recheck_drift, :republish]) do
      authorize_if expr(state == :published)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "case"

    # A single stable topic for list views plus a per-case topic for detail views.
    publish_all :create, ["all"]
    publish_all :update, ["all"]
    publish_all :update, [[:id]]
    publish_all :destroy, ["all"]
  end

  changes do
    # Updates always run against server-loaded snapshots. Rejecting any write
    # whose row moved since that load (StaleRecord) is what entitles the
    # update policies to trust `changeset.data`. :refresh_derivation is exempt:
    # it only rewrites derived caches and runs nested inside :publish, where a
    # version bump would trip the outer changeset's own lock. :grant_access and
    # :report_to_github are exempt for the same reason: each writes a child row
    # and nothing on the case, so locking them would make two people adding two
    # different collaborators collide. :set_predisclosure_lists and
    # :sync_predisclosure_lists write only the lists' join rows, the same way. :remind_disclosure_overdue is exempt
    # because it runs on a schedule and writes only its own bookkeeping, so
    # locking it would fail an edit that happens to land in the same moment.
    change optimistic_lock(:version),
      on: [:update],
      where: [
        negate(
          action_is([
            :refresh_derivation,
            :grant_access,
            :report_to_github,
            :set_predisclosure_lists,
            :sync_predisclosure_lists,
            :remind_disclosure_overdue
          ])
        )
      ]

    # The TLP label and the planned disclosure date decide whether a selector
    # list takes the case.
    change run_oban_trigger(:sync_predisclosure_lists),
      on: [:update],
      where: [action_is([:edit, :apply_proposal])]

    change set_attribute(:accepted_at, &DateTime.utc_now/0),
      on: [:create],
      where: [
        negate(
          action_is([
            :submit_report,
            :submit_report_from_hex,
            :submit_from_github_advisory,
            :split
          ])
        )
      ]
  end

  attributes do
    uuid_primary_key :id

    attribute :search_vector, TSVector do
      writable? false
      public? false
      generated? true
      select_by_default? false
    end

    attribute :state, State do
      description "Lifecycle state of the case."
      allow_nil? false
      default :draft
      public? true
    end

    attribute :version, :integer do
      description "Optimistic lock counter; every update bumps it and rejects stale snapshots."
      allow_nil? false
      default 1
      public? false
    end

    attribute :title, :string do
      description "The CVE title (containers.cna.title). Required to publish."
      constraints max_length: 500
      public? true
    end

    attribute :description_md, :string do
      description """
      Markdown source of the CVE description — what the vulnerability IS. Required to publish.

      Do not list the affected versions here. The published record appends them
      itself ("This issue affects plug: from 0.1.0 before 1.16.6."), derived
      from the case's affected packages, so writing that sentence yourself would
      publish it twice.
      """

      constraints max_length: 50_000
      public? true
    end

    attribute :workarounds_md, :string do
      description "Markdown workarounds; omitted from the record when nil."
      constraints max_length: 50_000
      public? true
    end

    attribute :configurations_md, :string do
      description "Markdown configuration preconditions; omitted when nil."
      constraints max_length: 50_000
      public? true
    end

    attribute :solutions_md, :string do
      description "Markdown solution description; omitted when nil."
      constraints max_length: 50_000
      public? true
    end

    attribute :technical_analysis_md, :string do
      description "Markdown technical analysis of the vulnerability (containers.cna.x_technicalAnalysis); omitted when nil."
      constraints max_length: 50_000
      public? true
    end

    attribute :proof_of_concept_md, :string do
      description "Markdown proof of concept (containers.cna.x_proofOfConcept); omitted when nil."
      constraints max_length: 50_000
      public? true
    end

    attribute :discovery, Discovery do
      description "How the vulnerability was discovered (source.discovery)."
      allow_nil? false
      default :unknown
      public? true
    end

    attribute :tlp, Tlp do
      description """
      The TLP 2.0 marking of the case: a label and an optional caveat. Every
      case starts at TLP:RED. Publishing sets TLP:CLEAR and drops the caveat.
      """

      allow_nil? false
      default %Tlp{label: :red}
      public? true
    end

    attribute :planned_disclosure_at, :utc_datetime do
      description """
      When the case is planned to go public. Once it is more than 8 hours past
      and the case is not published, the people on the case get a reminder to
      set a new date.
      """

      public? true
    end

    attribute :disclosure_reminded_for, :utc_datetime do
      description "The planned disclosure date the last overdue reminder was sent for."
    end

    attribute :date_public, :utc_datetime do
      description "When the vulnerability was publicly disclosed (datePublic); omitted when nil."
      public? true
    end

    attribute :timeline, {:array, TimelineEntry} do
      description "Significant events, rendered as timeline[]. Rarely used."
      constraints max_length: 100
      allow_nil? false
      default []
      public? true
    end

    attribute :cna_override, Varsel.Types.Map do
      constraints max_encoded_size: 262_144

      description """
      Escape hatch: RFC 7396 JSON Merge Patch applied to the fully rendered
      CNA container as the final render step.
      """

      public? true
    end

    attribute :internal_notes, :string do
      description "Markdown working notes for the case team. Never rendered into the record."
      constraints max_length: 50_000
      public? true
    end

    attribute :closed_reason, :string do
      description "Why the case was closed."
      constraints max_length: 2_000
      public? true
    end

    attribute :cve_assigned_at, :utc_datetime do
      description "When the CVE ID was assigned to this case (dateAssigned); omitted when nil."
      public? true
    end

    attribute :accepted_at, :utc_datetime_usec do
      description """
      When the CNA took the case on. Nil while a reported case waits for that
      decision, and for good on one that was rejected, withdrawn or merged.
      """

      public? true
    end

    attribute :published_at, :utc_datetime do
      description "When the case was first successfully published to MITRE."
      public? true
    end

    attribute :record_drift, Varsel.Cases.Case.RecordDrift do
      description "How the current render of a published case compares to its published records. Nil until checked."
      public? true
    end

    attribute :drift_checked_at, :utc_datetime_usec do
      description "When record_drift was last computed. Nil queues a check."
      public? true
    end

    timestamps()
  end

  relationships do
    belongs_to :cve_record, Varsel.CVE.CveRecord do
      description "The reserved/published MITRE CVE record backing this case."
      allow_nil? true
      public? true
    end

    has_many :predisclosure_list_members, ListMember do
      description "The pre-disclosure lists the case is on, as join rows."
      public? true
    end

    many_to_many :manual_predisclosure_lists, PredisclosureList do
      description "The manual pre-disclosure lists the case is on."
      through ListMember
      source_attribute_on_join_resource :case_id
      destination_attribute_on_join_resource :list_id
      filter expr(kind == :manual)
    end

    many_to_many :predisclosure_lists, PredisclosureList do
      description "The pre-disclosure lists the case is on. Their subscribers may read, comment and propose."
      through ListMember
      source_attribute_on_join_resource :case_id
      destination_attribute_on_join_resource :list_id
      public? true
    end

    has_many :assignments, Varsel.Cases.CaseAssignment do
      public? true
    end

    has_many :invites, Varsel.Cases.CaseInvite do
      public? true
    end

    has_many :affected_packages, Varsel.Cases.AffectedPackage do
      public? true

      sort vendor_order: :asc,
           product_order: :asc,
           repo_url_order: :asc,
           inserted_at: :asc,
           id: :asc
    end

    has_many :references, Varsel.Cases.CaseReference do
      public? true
      sort position: :asc
    end

    has_many :credits, Varsel.Cases.CaseCredit do
      public? true
      sort ci_name: :asc, name: :asc, id: :asc
    end

    has_many :weaknesses, Varsel.Cases.CaseWeakness do
      public? true
      sort cwe_id: :asc
    end

    has_many :impacts, Varsel.Cases.CaseImpact do
      public? true
      sort capec_id: :asc
    end

    has_many :metrics, CaseMetric do
      public? true
      sort general: :desc, scenario_order: :asc, scenario: :asc
    end

    has_one :general_metric, CaseMetric do
      description "The score for the GENERAL scenario, which sets the case's severity."
      public? true
      filter expr(scenario == "GENERAL")
    end

    has_many :proposals, Varsel.Cases.Proposal do
      public? true
    end

    has_many :comments, Varsel.Cases.Comment do
      public? true
    end

    many_to_many :vulnerability_reports, VulnerabilityReport do
      description "The inbound reports this case came from or took over."
      through Varsel.Cases.CaseReport
      source_attribute_on_join_resource :case_id
      destination_attribute_on_join_resource :vulnerability_report_id
      public? true
    end

    belongs_to :merged_into, __MODULE__ do
      description "The case that took over this case's reports, once merged."
      allow_nil? true
      public? true
    end

    has_one :github_advisory_link, Varsel.Cases.GitHubAdvisoryLink do
      description "The GitHub security advisory this case is linked to, if any."
      public? true
    end
  end

  signals_in do
    from Signals do
      on :case_merged, :absorb_merged,
        get_by: [id: :into_case_id],
        inputs: [source_case_id: :case_id]
    end

    from Varsel.CVE.Signals do
      on :cve_record_published, :mark_published,
        read_action: :publishing,
        get_by: [cve_record_id: :cve_record_id],
        delivery: {AshOban.Signals, queue: :cve_publishing, max_attempts: 3, unique: [keys: [:cve_record_id]]}
    end
  end

  calculations do
    # What a user may do on the case, for policies and pages alike. Policies
    # pass `actor_id: ^actor(:id), actor_role: ^actor(:role)`. A create has no
    # row yet, so its policy asks through `exists(case, ...)`. Ash cannot
    # decide a calculation before the query, so a policy puts its role check
    # first to refuse up front.
    calculate :can_read,
              :boolean,
              expr(
                (not is_nil(^arg(:actor_role)) and ^arg(:actor_role) == :poc) or
                  exists(assignments, user_id == ^arg(:actor_id)) or
                  exists(predisclosure_lists.subscribers, user_id == ^arg(:actor_id))
              ) do
      description "Whether the user may read the case: a POC, assigned to it, or on a pre-disclosure list that holds it."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_comment,
              :boolean,
              expr(can_read(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description "Whether the user may comment on the case."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_propose,
              :boolean,
              expr(can_read(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description "Whether the user may propose changes to the case."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    # Writing needs a CNA role or a maintainer or coordinator case role as well
    # as an assignment: an observer proposes instead.
    calculate :can_edit_content,
              :boolean,
              expr(
                can_triage(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role)) or
                  exists(
                    assignments,
                    user_id == ^arg(:actor_id) and role in [:maintainer, :coordinator]
                  )
              ) do
      description """
      Whether the user may change the case and its facts directly, and
      refresh their derivation: a POC, a supporter assigned to it, or its
      maintainer or coordinator. Only a POC or supporter sets a repository URL.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_decide_proposals,
              :boolean,
              expr(can_edit_content(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description """
      Whether the user may accept or decline the case's proposals: a POC, a
      supporter assigned to it, or its maintainer or coordinator. Only a POC
      or supporter accepts a proposal that sets a repository URL.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_manage_advisory,
              :boolean,
              expr(can_edit_content(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description """
      Whether the user may report the case to GitHub, link or unlink its
      advisory, and pull the advisory onto the case: a POC, a supporter
      assigned to it, or its maintainer or coordinator.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_manage_people,
              :boolean,
              expr(can_edit_content(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description """
      Whether the user may give people access to the case, set their case
      roles and withdraw its invites: a POC, a supporter assigned to it, or
      its maintainer or coordinator.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_progress,
              :boolean,
              expr(can_edit_content(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description """
      Whether the user may request review of the case and reopen it: a POC,
      a supporter assigned to it, or its maintainer or coordinator.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_take_cve_id,
              :boolean,
              expr(can_triage(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description "Whether the user may give the case the next free CVE ID: a POC, or a supporter assigned to it."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_close,
              :boolean,
              expr(can_triage(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role))) do
      description "Whether the user may close the case: a POC, or a supporter assigned to it."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_triage,
              :boolean,
              expr(
                not is_nil(^arg(:actor_role)) and
                  (^arg(:actor_role) == :poc or
                     (^arg(:actor_role) == :supporter and
                        exists(assignments, user_id == ^arg(:actor_id))))
              ) do
      description """
      Whether the user may decide if the CNA takes the case on, and merge or
      split it: a POC, or a supporter assigned to it.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_refresh_advisory,
              :boolean,
              expr(
                (not is_nil(^arg(:actor_role)) and ^arg(:actor_role) == :poc) or
                  exists(assignments, user_id == ^arg(:actor_id))
              ) do
      description "Whether the user may read the linked GitHub advisory again: a POC, or assigned to it."
      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :can_push_advisory,
              :boolean,
              expr(
                can_manage_advisory(actor_id: ^arg(:actor_id), actor_role: ^arg(:actor_role)) or
                  (is_nil(^arg(:actor_role)) and exists(assignments, user_id == ^arg(:actor_id)) and
                     github_advisory_link.reached_by_user(user_id: ^arg(:actor_id)))
              ) do
      description """
      Whether the user may write the case onto the linked GitHub advisory: a
      POC, a supporter assigned to it, or a user without a role assigned to it
      whose GitHub login reaches the EEF CNA app's installation on the
      advisory's repository.
      """

      public? true
      argument :actor_id, :uuid, allow_nil?: true
      argument :actor_role, :atom, allow_nil?: true
    end

    # The content freeze: case content may change while the case is triaged
    # and while it is in :draft or :review, or in :approved by a POC, so late
    # detail lands without a reopen. From :publishing on the record is MITRE's
    # and an amendment reopens.
    calculate :content_editable,
              :boolean,
              expr(
                state in [:submitted, :triage, :draft, :review] or
                  (state == :approved and
                     (not is_nil(^arg(:actor_role)) and ^arg(:actor_role) == :poc))
              ) do
      description "Whether the content of the case may change now, for a user with the given role."
      public? true
      argument :actor_role, :atom, allow_nil?: true
    end

    calculate :cve_id, :string, expr(cve_record.cve_id) do
      description "The assigned CVE ID, if any."
      public? true
    end

    calculate :url, :string, Varsel.Cases.Case.Calculations.Url do
      description "The absolute URL of the case page."
      public? true
    end

    calculate :upstream_cve, :boolean, expr(cve_record.upstream == true) do
      description "Another CNA assigned the case's CVE ID. The case publishes an enrichment of it."
      public? true
    end

    calculate :upstream_cve_reserved,
              :boolean,
              expr(cve_record.upstream == true and is_nil(cve_record.cve_json)) do
      description "The upstream CVE ID is still RESERVED at MITRE, so the enrichment cannot be published yet."
      public? true
    end

    calculate :cve_json, :map, expr(cve_record.cve_json) do
      description "The stored CVE record of the assigned CVE ID, if any."
      public? true
    end

    # websearch_to_tsquery tolerates arbitrary input without raising, and
    # honors the OR and quoted-phrase operators a caller may type.
    #
    # A vector matches whole lexemes only. Substring matching sits alongside it
    # so a half-typed word still finds its case.
    calculate :matches_query,
              :boolean,
              expr(
                fragment("? @@ websearch_to_tsquery('english', ?)", search_vector, ^arg(:query)) or
                  fragment(
                    "? @@ websearch_to_tsquery('english', ?)",
                    cve_record.search_vector,
                    ^arg(:query)
                  ) or
                  contains(string_downcase(title), ^arg(:query)) or
                  contains(string_downcase(cve_record.cve_id), ^arg(:query)) or
                  exists(affected_packages, matches_query(query: ^arg(:query)))
              ) do
      description """
      Whether the case matches a search term: its own text, its CVE ID, the
      published record's text, or the name of any affected package.
      """

      public? false

      argument :query, :string do
        allow_nil? false
      end
    end

    # `||` against NULL is NULL. A case with no packages and a case with no CVE
    # record both reach this with one, so each side coalesces to stay rankable.
    calculate :search_rank,
              :float,
              expr(
                fragment(
                  """
                  ts_rank(
                    ? || coalesce(?, ''::tsvector) || coalesce(?, ''::tsvector),
                    websearch_to_tsquery('english', ?)
                  )\
                  """,
                  search_vector,
                  package_search_vector,
                  cve_record.search_vector,
                  ^arg(:query)
                )
              ) do
      public? false

      argument :query, :string do
        allow_nil? false
      end
    end

    calculate :affects_repo,
              :boolean,
              expr(fragment("regexp_replace(?, ?, '')", ^arg(:repo_url), "(\\.git)?/*$") in affected_repos) do
      description """
      Whether the case affects the given repository, comparing normalized URLs
      so `.git`, a trailing slash and casing do not matter.
      """

      public? true

      argument :repo_url, :ci_string do
        allow_nil? false
        constraints allow_empty?: false, trim?: true
      end
    end

    calculate :cvss_score, :float, Varsel.Cases.Case.Calculations.CvssScore do
      description "The CVSS v4.0 base score of the GENERAL scenario, or nil when the case has none yet."
      public? true
    end

    calculate :severity_bucket, :atom, Varsel.Cases.Case.Calculations.SeverityBucket do
      description """
      The severity rating (none/low/medium/high/critical) `:cvss` derived from
      the GENERAL scenario's vector, or nil when the case has none yet.
      """

      public? true
      constraints one_of: [:none, :low, :medium, :high, :critical]
    end

    calculate :affected_summary,
              :string,
              Varsel.Cases.Case.Calculations.AffectedSummary do
      public? true
      filterable? false

      description """
      The "This issue affects …" sentence the published record appends to the
      description, derived from the case's affected packages. Read it to see
      what will ship; never write it into `description_md` yourself.
      """
    end

    calculate :derived_references,
              {:array, Varsel.Cases.Case.DerivedReference},
              Varsel.Cases.Case.Calculations.DerivedReferences do
      public? true
      filterable? false

      description """
      The references the published record adds on its own — the linked GitHub
      advisory, the cna.erlef.org / osv.dev self-links, the version-scheme page
      and the introducing and fix commit links — as rendered `{"url", "tags",
      "name"}` maps. Read it to see what will ship; never store these as
      references yourself.
      """
    end

    calculate :preview,
              Varsel.Cases.Case.Calculations.Preview.Result,
              Varsel.Cases.Case.Calculations.Preview do
      public? true
      filterable? false

      description """
      The full CVE record, applied overrides and publish blockers — without
      publishing. Loadable only on a case the actor may read, so the case read
      policy is its authorization.
      """
    end

    calculate :validation,
              Varsel.CVE.CveValidation.Result,
              Varsel.Cases.Case.Calculations.Validation do
      public? true
      filterable? false

      description """
      The validation result (`valid` + `errors`) for the case's rendered
      record: schema, cvelint, hex and EEF checks, or only the schema for an
      upstream CVE. Loadable only on a case the actor may read.
      """
    end

    calculate :published_container, :map, Varsel.Cases.Case.Calculations.PublishedContainer do
      filterable? false

      description """
      This CNA's container currently published on the case's CVE record (the
      ADP container for an upstream CVE), or nil when the case was never
      published — for diffing against :preview.
      """
    end

    calculate :published_osv, :map, Varsel.Cases.Case.Calculations.PublishedOsv do
      filterable? false

      description """
      The OSV document currently published for the case's CVE record, or nil
      when there is none — for diffing against :preview.
      """
    end

    calculate :derivation_state, DerivationState, DerivationState.Worst do
      description """
      What this case's derived version data is worth as a whole: the state of
      whichever product most needs attention, since deriving runs case-wide and
      the record is only as trustworthy as its least-derived product. Nil for a
      case with no affected products.
      """

      public? true
    end
  end

  aggregates do
    custom :package_search_vector, :affected_packages, TSVector do
      description "Every affected package's search vector, concatenated into one."
      implementation {Varsel.Cases.Case.Aggregates.ConcatVectors, field: :search_vector}
    end

    list :affected_repos, :affected_packages, :normalized_repo_url do
      description "The normalized repository URLs of every package this case affects."
      sort []
    end

    list :package_derivation_states, :affected_packages, :derivation_state do
      description "Each affected product's derivation state, for the case-wide summary."
      sort []
    end

    max :derivation_cached_at, :affected_packages, :derivation_cached_at do
      description "When any of this case's products last derived."
    end

    count :report_count, :vulnerability_reports do
      description "How many vulnerability reports were consolidated into this case."
    end

    count :comment_count, :comments do
      description "How many comments the case's discussion stream holds."
    end

    # The actor's own unread notifications are what "unseen" means here, so a
    # comment they wrote is never unseen, and someone who turned the in-app
    # kind off is never told. `count` holds the comments one row absorbed.
    sum :unseen_comment_count, Varsel.Notifications.Notification, :count do
      description "How many of the case's comments the acting user has not seen."

      filter expr(
               case_id == parent(id) and kind == :comment_posted and is_nil(read_at) and
                 user_id == ^actor(:id)
             )
    end
  end

  identities do
    identity :unique_cve_record, [:cve_record_id]
  end
end
