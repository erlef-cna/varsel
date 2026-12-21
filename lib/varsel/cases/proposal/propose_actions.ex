# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Proposal.ProposeActions do
  @moduledoc """
  The specialized, strongly-typed `propose_*` create actions of
  `Varsel.Cases.Proposal`, split into a Spark DSL fragment to keep the main
  resource focused on the core proposal lifecycle (reads, the private generic
  `:propose`, accept/decline/withdraw, policies, storage).

  Each action declares only the payload of one target/operation;
  `Varsel.Cases.Proposal.Changes.PackProposal` folds its typed arguments into
  the generic proposal shape. The shared author change and the
  CaseState / ValidTarget validations live on the parent resource's
  `changes`/`validations` blocks (`on: [:create]`), so they apply here too.
  Only the `:proposal_opened` emit repeats, because Ash takes an `emit` per
  action and has no resource-wide form. These actions are the public MCP/GraphQL
  surface; the generic `:propose` stays private.
  """

  use Spark.Dsl.Fragment, of: Ash.Resource

  alias Varsel.Cases.AffectedPackage.ProgramFile
  alias Varsel.Cases.AffectedPackage.ProposableField
  alias Varsel.Cases.PackageChannel.ChannelInput
  alias Varsel.Cases.Proposal.Changes.PackProposal
  alias Varsel.Cases.Proposal.FieldValue
  alias Varsel.Cases.Signals
  alias Varsel.Cases.VersionEvent.EventInput
  alias Varsel.Types.CVSS

  actions do
    create :propose_credit do
      description """
      Proposes adding a credit (contributor) to the case.

      Give the person's provider handles when known: an accepted credit is
      linked to the account holding one, takes the name and organization that
      account asked to be credited as where the proposal leaves them blank,
      and a handle is confirmed at its provider on acceptance.
      """

      accept [:case_id, :reasoning]
      argument :name, :string, allow_nil?: false

      argument :credit_types, {:array, Varsel.Cases.CaseCredit.CreditType} do
        description "Every role the person had. The record lists one credit per role."
        allow_nil? false
        constraints min_length: 1
      end

      argument :organization, :string

      argument :handles, {:array, Varsel.Cases.CaseCredit.Handle} do
        description "The provider accounts the person goes by, as {strategy, username}."
      end

      change {PackProposal, target: :credit, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_description do
      description """
      Proposes setting the case description (markdown) — what the vulnerability IS.

      Do not list the affected versions: the published record appends them
      automatically from the case's affected packages.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: false
      change {PackProposal, target: :case, operation: :set, field: :description_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_title do
      description "Proposes setting the case title."
      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: false
      change {PackProposal, target: :case, operation: :set, field: :title}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_workarounds do
      description """
      Proposes setting the case workarounds (markdown). The section is
      optional: pass an explicit null value to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :workarounds_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_configurations do
      description """
      Proposes setting the affected configurations (markdown). The section is
      optional: pass an explicit null value to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :configurations_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_solutions do
      description """
      Proposes setting the case solutions (markdown). The section is optional:
      pass an explicit null value to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :solutions_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_technical_analysis do
      description """
      Proposes setting the case's technical analysis (markdown): how the
      vulnerability works, step by step. Published as
      containers.cna.x_technicalAnalysis. The section is optional: pass an
      explicit null value to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :technical_analysis_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_proof_of_concept do
      description """
      Proposes setting the case's proof of concept (markdown): the minimum
      steps that reproduce the issue. Published as
      containers.cna.x_proofOfConcept. The section is optional: pass an
      explicit null value to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :proof_of_concept_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_internal_notes do
      description """
      Proposes setting the case's internal working notes (markdown). These are
      for the case team only and are never rendered into the published record,
      so keep anything that belongs in the advisory in the real fields. Pass an
      explicit null value to propose clearing them.
      """

      accept [:case_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :internal_notes}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_discovery do
      description "Proposes setting how the vulnerability was discovered."
      accept [:case_id, :reasoning]
      argument :value, Varsel.Cases.Case.Discovery, allow_nil?: false
      change {PackProposal, target: :case, operation: :set, field: :discovery}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_tlp do
      description """
      Proposes setting the TLP 2.0 marking of the case: the label, and an
      optional caveat with extra sharing limits. The proposal replaces both.
      Leave out the caveat to propose a marking without one.
      """

      accept [:case_id, :reasoning]
      argument :value, Varsel.Cases.Case.Tlp, allow_nil?: false
      change {PackProposal, target: :case, operation: :set, field: :tlp}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_metric do
      description """
      Proposes adding a CVSS v4.0 score (a CVSS:4.0/... vector) for one
      scenario. The GENERAL scenario is the score that applies when no more
      specific scenario matches. It sets the case's severity, and a case needs
      one to publish. Give any other scenario as plain text that names the
      conditions under which its score applies. A case has at most one score
      per scenario: use propose_metric_cvss to change an existing one.
      """

      accept [:case_id, :reasoning]

      argument :scenario, :string do
        description "Plain text, no markdown, at most 4096 characters. Defaults to GENERAL."
        default "GENERAL"
        constraints max_length: 4096
      end

      argument :cvss_v4, CVSS do
        allow_nil? false
        constraints version: [:v4]
      end

      change {PackProposal, target: :metric, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_metric_cvss do
      description """
      Proposes setting the CVSS v4.0 vector (a CVSS:4.0/... string) of a
      scenario score that is already on the case (target_id). Use
      propose_delete with target metric to propose removing the score.
      """

      accept [:case_id, :target_id, :reasoning]

      argument :value, CVSS do
        allow_nil? false
        constraints version: [:v4]
      end

      change {PackProposal, target: :metric, operation: :set, field: :cvss_v4}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_metric_scenario do
      description """
      Proposes setting the scenario text of a score that is already on the
      case (target_id): plain text, no markdown, at most 4096 characters.
      GENERAL makes it the score that applies when no more specific scenario
      matches.
      """

      accept [:case_id, :target_id, :reasoning]

      argument :value, :string do
        allow_nil? false
        constraints max_length: 4096
      end

      change {PackProposal, target: :metric, operation: :set, field: :scenario}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_planned_disclosure do
      description """
      Proposes setting when the case is planned to go public. Pass an explicit
      null value to propose removing the date.
      """

      accept [:case_id, :reasoning]
      argument :value, :utc_datetime, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :planned_disclosure_at}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_date_public do
      description """
      Proposes setting the public disclosure date. Pass an explicit null value
      to propose removing it.
      """

      accept [:case_id, :reasoning]
      argument :value, :utc_datetime, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :date_public}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_timeline do
      description "Proposes setting the disclosure timeline entries."
      accept [:case_id, :reasoning]
      argument :value, {:array, Varsel.Cases.Case.TimelineEntry}, allow_nil?: false
      change {PackProposal, target: :case, operation: :set, field: :timeline}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_cna_override do
      description """
      Proposes setting the raw CNA container override map. Pass an explicit
      null value to propose dropping the override.
      """

      accept [:case_id, :reasoning]
      argument :value, :map, allow_nil?: true
      change {PackProposal, target: :case, operation: :set, field: :cna_override}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_weakness do
      description "Proposes adding a CWE weakness to the case."
      accept [:case_id, :reasoning]
      argument :cwe_id, :integer, allow_nil?: false
      change {PackProposal, target: :weakness, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_impact do
      description """
      Proposes adding a CAPEC attack-pattern impact to the case, optionally
      with a markdown description of the impact scenario: what an attacker
      gains and who is affected in practice. Leave out version ranges and
      the CVSS score; they are carried by other fields.
      """

      accept [:case_id, :reasoning]
      argument :capec_id, :integer, allow_nil?: false
      argument :description_md, :string
      change {PackProposal, target: :impact, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_impact_description do
      description """
      Proposes setting the markdown description of an impact that is already
      on the case (target_id). Pass an explicit null value to propose
      removing it, which puts the CAPEC catalog name back in its place.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :value, :string, allow_nil?: true
      change {PackProposal, target: :impact, operation: :set, field: :description_md}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_reference do
      description """
      Proposes adding a reference URL to the case. Tags are e.g.
      ["vendor-advisory"], ["patch"], ["x_version-scheme"]. Do NOT propose the
      cna.erlef.org/cves/... or osv.dev/... references, nor the introducing
      and fix commits -- Varsel adds those automatically.
      """

      accept [:case_id, :reasoning]
      argument :url, :string, allow_nil?: false

      argument :name, :string do
        description "What the link is shown as, often the page's title."
      end

      argument :tags, {:array, :string}
      change {PackProposal, target: :reference, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_affected_package do
      description """
      Proposes adding an affected package to the case, together with its
      distribution channels and version boundary facts in one proposal —
      accepting it creates the package and all its children at once. This is the
      normal way to add a product; reach for propose_package_channel /
      propose_version_event only to extend a package that is already accepted.

      In channels, list the distribution channels only — the source repo's
      pkg:github channel is derived from repo_url, so you normally don't add it
      (do so only for something like a second forge host).

      version_events are package-global boundaries. When channels genuinely need
      different versions from each other, don't try to express it here — stop
      and involve a human.
      """

      accept [:case_id, :reasoning]
      argument :vendor, :string, allow_nil?: false
      argument :product, :string, allow_nil?: false
      argument :repo_url, :string
      argument :cpe, :string
      argument :program_files, {:array, ProgramFile}
      argument :platforms, {:array, :string}
      argument :allow_unreleased_fix, :boolean
      argument :allow_unreleased_intro, :boolean
      argument :repo_unreachable, :boolean
      argument :channels, {:array, ChannelInput}
      argument :version_events, {:array, EventInput}
      change {PackProposal, target: :affected_package, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_affected_package_change do
      description """
      Proposes setting one field of an affected package that is already on the
      case (target_id). Propose each changed field separately. To change a
      package, use this, not propose_delete followed by a new
      propose_affected_package. The field's description says what shape the
      value takes. Pass null to clear repo_url or cpe.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :field, ProposableField, allow_nil?: false
      argument :value, FieldValue, allow_nil?: true
      change {PackProposal, target: :affected_package, operation: :set, field: :argument}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_package_channel_change do
      description """
      Proposes setting one field of a distribution channel that is already on
      the case (target_id). Propose each changed field separately. To change a
      channel, use this, not propose_delete followed by a new
      propose_package_channel. The field's description says what shape the
      value takes.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :field, Varsel.Cases.PackageChannel.ProposableField, allow_nil?: false
      argument :value, FieldValue, allow_nil?: true
      change {PackProposal, target: :package_channel, operation: :set, field: :argument}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_version_event_change do
      description """
      Proposes setting one field of a version boundary that is already on the
      case (target_id). Propose each changed field separately. To change a
      boundary, use this, not propose_delete followed by a new
      propose_version_event. The field's description says what shape the value
      takes.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :field, Varsel.Cases.VersionEvent.ProposableField, allow_nil?: false
      argument :value, FieldValue, allow_nil?: true
      change {PackProposal, target: :version_event, operation: :set, field: :argument}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_reference_change do
      description """
      Proposes setting one field of a reference that is already on the case
      (target_id). Propose each changed field separately. To change a
      reference, use this, not propose_delete followed by a new
      propose_reference. The field's description says what shape the value
      takes.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :field, Varsel.Cases.CaseReference.ProposableField, allow_nil?: false
      argument :value, FieldValue, allow_nil?: true
      change {PackProposal, target: :reference, operation: :set, field: :argument}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_credit_change do
      description """
      Proposes setting one field of a credit that is already on the case
      (target_id). Propose each changed field separately. To change a credit,
      use this, not propose_delete followed by a new propose_credit. The
      field's description says what shape the value takes.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :field, Varsel.Cases.CaseCredit.ProposableField, allow_nil?: false
      argument :value, FieldValue, allow_nil?: true
      change {PackProposal, target: :credit, operation: :set, field: :argument}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_otp_affected_package do
      description """
      Proposes adding an Erlang/OTP affected package (preset) to the case: one
      pkg:otp/<application> channel per listed application plus a version
      boundary fact per commit, with vendor/product/repo/CPE prefilled. Paths in
      program_files are repository-root-relative. When vulnerable code moved
      between OTP applications over time, additionally propose channel-scoped
      version events bounding the former application's channel.
      """

      accept [:case_id, :reasoning]
      argument :applications, {:array, :string}, allow_nil?: false
      argument :introduced_commit, :string
      argument :fixed_commits, {:array, :string}
      argument :program_files, {:array, ProgramFile}
      change {PackProposal, target: :affected_package, operation: :insert, preset: :otp}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_elixir_affected_package do
      description "Proposes adding an Elixir affected package (preset) to the case."
      accept [:case_id, :reasoning]
      argument :applications, {:array, :string}, allow_nil?: false
      argument :introduced_commit, :string
      argument :fixed_commits, {:array, :string}
      argument :program_files, {:array, ProgramFile}
      change {PackProposal, target: :affected_package, operation: :insert, preset: :elixir}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_gleam_affected_package do
      description "Proposes adding a Gleam affected package (preset) to the case."
      accept [:case_id, :reasoning]
      argument :introduced_commit, :string
      argument :fixed_commits, {:array, :string}
      argument :program_files, {:array, ProgramFile}
      change {PackProposal, target: :affected_package, operation: :insert, preset: :gleam}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_package_channel do
      description """
      Proposes adding a distribution channel to an affected package that is
      already accepted (target_id); for a new package, author its channels
      inline on propose_affected_package instead. The source repository's own
      channel is derived from the package's repo_url — normally you don't add
      it here (do so only for something like a second forge host).
      """

      accept [:case_id, :target_id, :reasoning]
      argument :kind, Varsel.Cases.PackageChannel.Kind
      argument :purl_type, Varsel.Cases.PackageChannel.PurlType
      argument :namespace, :string
      argument :name, :string
      argument :domain, :string
      argument :qualifiers, :map
      argument :subpath, :string
      argument :version_type, Varsel.Cases.PackageChannel.VersionType
      argument :tag_prefix, :string
      argument :tag_suffixes, {:array, :string}
      argument :versions_override, {:array, :map}
      argument :entry_override, :map
      change {PackProposal, target: :package_channel, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_version_event do
      description """
      Proposes adding a version boundary event under an affected package
      (target_id). package_channel_id scopes the boundary to one channel of
      that package — a date boundary on a service channel, or a channel whose
      versions genuinely differ from the repo derivation. The channels derived
      from that channel use the scoped boundary too: the repository channel
      bounds the release channels, and the pkg:software-id/erlang.org/otp
      channel bounds the pkg:otp application channels.
      """

      accept [:case_id, :target_id, :reasoning]
      argument :event, Varsel.Cases.VersionEvent.Event, allow_nil?: false
      argument :commit_sha, :string
      argument :version, :string
      argument :package_channel_id, :uuid
      argument :note, :string
      change {PackProposal, target: :version_event, operation: :insert}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end

    create :propose_delete do
      description "Proposes removing a child row (addressed by target/target_id)."
      accept [:case_id, :target, :target_id, :reasoning]
      change {PackProposal, operation: :delete}

      emit Signals, :proposal_opened, values: [actor_id: actor(:id)]
    end
  end
end
