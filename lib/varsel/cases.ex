# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases do
  @moduledoc false
  use Ash.Domain,
    otp_app: :varsel,
    extensions: [AshAdmin.Domain, AshAi, AshGraphql.Domain, AshPaperTrail.Domain]

  alias Varsel.Cases.AffectedPackage
  alias Varsel.Cases.Attachment
  alias Varsel.Cases.Case
  alias Varsel.Cases.CaseAssignment
  alias Varsel.Cases.CaseCredit
  alias Varsel.Cases.CaseImpact
  alias Varsel.Cases.CaseInvite
  alias Varsel.Cases.CaseMetric
  alias Varsel.Cases.CaseReference
  alias Varsel.Cases.CaseReport
  alias Varsel.Cases.CaseWeakness
  alias Varsel.Cases.Comment
  alias Varsel.Cases.CommentReaction
  alias Varsel.Cases.GitHubAdvisoryLink
  alias Varsel.Cases.GitHubManualRequest
  alias Varsel.Cases.PackageChannel
  alias Varsel.Cases.Proposal
  alias Varsel.Cases.VersionEvent
  alias Varsel.Cases.VulnerabilityReport

  admin do
    show? true
  end

  @advisory_link_fields [
    :id,
    :case_id,
    :ghsa_id,
    :owner,
    :repo,
    :html_url,
    :state,
    :title,
    :cve_id,
    :fetched_at
  ]

  tools do
    # Opening a fresh draft is the one lifecycle action exposed to the agent:
    # it creates the empty workspace the agent then fills via proposals, rather
    # than advancing or resolving an existing case (POC-only, same as the UI).
    tool :open_case, Case, :open, load: [:url]

    tool :open_case_from_github_advisory, Case, :open_from_github_advisory do
      description """
      Opens a draft case from a GitHub security advisory, given its URL or GHSA
      id, and links the case to it. Use it when a new case starts from an
      advisory. The case takes the advisory's title, description, CVSS v4
      vector as its GENERAL score, publication date, CWEs, credits and affected packages with
      their channels. It takes no version boundaries: the introducing and fix
      commits stay yours to establish. Use link_github_advisory for a case
      that already exists.
      """

      select [:id, :title, :state]
      load [:url]
    end

    # The advisory link: reading it and pulling from it. A push and a report
    # write to GitHub in the caller's name and stay in the human UI.
    tool :get_case_github_advisory, GitHubAdvisoryLink, :read do
      description """
      The GitHub advisory a case is linked to and the diff of the case against
      it, one row per field with `ours`, `theirs` and a `status` of same,
      differs, ours_only, theirs_only or not_derived. Affected packages come
      one row per distribution channel, named in `package`. All advisory
      entries that name one channel are in that row. A case without a link
      is not found.
      """

      get_by :case_id
      select @advisory_link_fields
      load [:diff]
    end

    tool :link_github_advisory, GitHubAdvisoryLink, :link do
      description """
      Links an existing case to the GitHub advisory at `advisory_url` (its URL
      or GHSA id) and answers with the link and the diff. A draft advisory is
      read with your own GitHub account. Linking is a content edit: the case
      has to be in draft or review. It changes no field of the case. Use
      pull_github_advisory afterwards to take fields over.
      """

      select @advisory_link_fields
      load [:diff]
    end

    tool :unlink_github_advisory, GitHubAdvisoryLink, :unlink do
      description """
      Removes the link between the case and its GitHub advisory. Fields
      already pulled stay on the case. The case has to be in draft or review.
      """

      identity :unique_case
      select @advisory_link_fields
    end

    tool :refresh_github_advisory_link, GitHubAdvisoryLink, :refresh do
      description """
      Reads the linked advisory from GitHub again and answers with the link
      and the diff. Use it before you read the diff when the advisory may
      have changed. It changes nothing on the case.
      """

      identity :unique_case
      select @advisory_link_fields
      load [:diff]
    end

    tool :pull_github_advisory, GitHubAdvisoryLink, :pull do
      description """
      Takes the given `fields` of the linked advisory over onto the case:
      title, the description sections description (the Summary), details,
      proof_of_concept, workarounds, configurations and solutions, then
      cvss_v4, weaknesses, credits, affected. A scalar or a section replaces
      the case's value. A pulled Summary does not keep the "This issue
      affects" sentence. The impact and references sections cannot be pulled.
      cvss_v4 is the case's GENERAL score. A set gains what the case lacks
      and never loses an entry.
      Affected packages arrive with their channels and no version boundaries.
      This is a direct edit, not a proposal, and a content edit: the case has
      to be in draft or review. It writes nothing to GitHub.
      """

      identity :unique_case
      select @advisory_link_fields
      load [:diff]
    end

    # Case reading + previews (policy-gated: POC or assigned; requires an API key actor).
    tool :list_cases, Case, :list_cases do
      load [:cve_id, :url]
    end

    tool :get_case, Case, :read do
      load [
        :cve_id,
        :url,
        :assignments,
        :invites,
        :references,
        :credits,
        :weaknesses,
        :impacts,
        :metrics,
        affected_packages: [:channels, :version_events]
      ]
    end

    tool :render_case_preview, Case, :read do
      select [:id]
      load [:preview]
    end

    tool :validate_case, Case, :read do
      select [:id]
      load [:validation]
    end

    tool :refresh_case_derivation, Case, :refresh_derivation do
      # Return the freshly derived preview so the caller can confirm the ranges
      # in one call instead of a follow-up render_case_preview.
      select [:id]
      load [:preview]
    end

    # Proposal workflow: discover → propose → discuss. Deliberately no
    # accept/decline/lifecycle tools — resolving proposals and moving cases
    # through their lifecycle stays in the human UI.
    tool :list_case_proposals, Proposal, :list_for_case do
      select [:id, :target, :target_id, :operation, :field_name, :proposed_value, :state]
    end

    tool :list_open_case_proposals, Proposal, :list_open_for_case do
      select [:id, :target, :target_id, :operation, :field_name, :proposed_value, :state]
    end

    tool :get_case_proposal, Proposal, :read do
      get_by :id
    end

    # One typed propose_* tool per field/child kind (the generic :propose stays
    # private; the agent picks the tool that names what it is changing).
    tool :propose_title, Proposal, :propose_title
    tool :propose_description, Proposal, :propose_description
    tool :propose_workarounds, Proposal, :propose_workarounds
    tool :propose_configurations, Proposal, :propose_configurations
    tool :propose_solutions, Proposal, :propose_solutions
    tool :propose_technical_analysis, Proposal, :propose_technical_analysis
    tool :propose_proof_of_concept, Proposal, :propose_proof_of_concept
    tool :propose_internal_notes, Proposal, :propose_internal_notes
    tool :propose_discovery, Proposal, :propose_discovery
    tool :propose_tlp, Proposal, :propose_tlp
    tool :propose_planned_disclosure, Proposal, :propose_planned_disclosure
    tool :propose_metric, Proposal, :propose_metric
    tool :propose_metric_cvss, Proposal, :propose_metric_cvss
    tool :propose_metric_scenario, Proposal, :propose_metric_scenario
    tool :propose_date_public, Proposal, :propose_date_public
    tool :propose_timeline, Proposal, :propose_timeline
    tool :propose_cna_override, Proposal, :propose_cna_override
    tool :propose_weakness, Proposal, :propose_weakness
    tool :propose_impact, Proposal, :propose_impact
    tool :propose_impact_description, Proposal, :propose_impact_description
    tool :propose_reference, Proposal, :propose_reference
    tool :propose_credit, Proposal, :propose_credit
    tool :propose_affected_package, Proposal, :propose_affected_package
    tool :propose_affected_package_change, Proposal, :propose_affected_package_change
    tool :propose_package_channel_change, Proposal, :propose_package_channel_change
    tool :propose_version_event_change, Proposal, :propose_version_event_change
    tool :propose_reference_change, Proposal, :propose_reference_change
    tool :propose_credit_change, Proposal, :propose_credit_change
    tool :propose_otp_affected_package, Proposal, :propose_otp_affected_package
    tool :propose_elixir_affected_package, Proposal, :propose_elixir_affected_package
    tool :propose_gleam_affected_package, Proposal, :propose_gleam_affected_package
    tool :propose_package_channel, Proposal, :propose_package_channel
    tool :propose_version_event, Proposal, :propose_version_event
    tool :propose_delete, Proposal, :propose_delete

    tool :withdraw_case_proposal, Proposal, :withdraw

    tool :list_case_reports, Case, :read do
      description "The vulnerability reports a case came from or took over, payloads included."
      get_by :id
      select [:id]

      load vulnerability_reports: [
             :id,
             :summary,
             :source,
             :report_json,
             :inserted_at,
             attachments: [:id, :filename, :content_type, :byte_size, :sha256, :mcp_uri]
           ]

      load_strict? true
    end

    tool :list_vulnerability_reports, VulnerabilityReport, :list_reports do
      select [:id, :summary, :source, :inserted_at, :updated_at]
      load cases: [:title, :state, :cve_id]
    end

    tool :get_vulnerability_report, VulnerabilityReport, :read do
      get_by :id

      load cases: [:title, :state, :cve_id],
           attachments: [:id, :filename, :content_type, :byte_size, :sha256, :mcp_uri]

      load_strict? true
    end

    tool :submit_vulnerability_report, Case, :submit_report do
      description "Reports a vulnerability to the CNA. It opens a case that the reporter is assigned to."
      select [:id, :title, :state]
    end

    tool :triage_case, Case, :triage
    tool :post_case_triage_recommendation, Comment, :post_triage_recommendation

    tool :list_case_comments, Comment, :list_for_case do
      load attachments: [:id, :filename, :content_type, :byte_size, :sha256, :mcp_uri]
    end

    tool :get_attachment, Attachment, :read do
      description """
      Fallback only. Use this tool only if your client cannot read MCP resources.
      Otherwise, read the resource at the file's `mcp_uri`.
      This tool returns one file attached to a comment or a vulnerability report.
      Its bytes are base64-encoded in `content_base64`.
      The listing tools give each file's `id` and `mcp_uri`.
      """

      get_by :id
      load [:mcp_uri, :content_base64]
    end

    tool :grant_case_access, Case, :grant_access do
      select [:id]
      load [:assignments, :invites]
    end
  end

  mcp_resources do
    mcp_resource :attachment, "eef-cna://attachments/{id}", Attachment, :read_file do
      title "Attached file"
      contents Attachment.McpContents
    end

    mcp_resource :comment_attachments,
                 "eef-cna://comments/{comment_id}/attachments",
                 Attachment,
                 :read_comment_files do
      title "Files attached to a comment"
      contents Attachment.McpContents
    end

    mcp_resource :report_attachments,
                 "eef-cna://reports/{vulnerability_report_id}/attachments",
                 Attachment,
                 :read_report_files do
      title "Files attached to a vulnerability report"
      contents Attachment.McpContents
    end
  end

  graphql do
    queries do
      list Case, :list_cases, :list_cases
      list VulnerabilityReport, :list_vulnerability_reports, :list_reports
      get Case, :get_case, :read

      list Proposal, :list_case_proposals, :list_for_case
      list Proposal, :list_open_case_proposals, :list_open_for_case
      get Proposal, :get_case_proposal, :read

      list Comment, :list_case_comments, :list_for_case
    end

    mutations do
      create Case, :open_case, :open
      update Case, :edit_case, :edit
      update Case, :request_case_review, :request_review
      update Case, :request_case_changes, :request_changes
      update Case, :approve_case, :approve
      update Case, :assign_case_cve_id, :assign_cve_id
      update Case, :link_case_upstream_cve, :link_upstream_cve
      update Case, :publish_case, :publish
      update Case, :reopen_case, :reopen
      update Case, :close_case, :close
      update Case, :refresh_case_derivation, :refresh_derivation
      update Case, :triage_case, :triage
      update Case, :accept_case, :accept
      update Case, :reject_case, :reject
      update Case, :withdraw_case, :withdraw
      update Case, :merge_case, :merge
      update Case, :set_case_predisclosure_lists, :set_predisclosure_lists
      create Case, :split_case, :split
      create Case, :submit_vulnerability_report, :submit_report

      create CaseAssignment, :assign_case_user, :assign
      destroy CaseAssignment, :unassign_case_user, :unassign
      update CaseAssignment, :set_case_assignment_role, :set_role

      create AffectedPackage, :add_affected_package, :add
      create AffectedPackage, :add_otp_affected_package, :add_otp
      create AffectedPackage, :add_elixir_affected_package, :add_elixir
      create AffectedPackage, :add_gleam_affected_package, :add_gleam
      update AffectedPackage, :edit_affected_package, :edit
      destroy AffectedPackage, :remove_affected_package, :remove

      create PackageChannel, :add_package_channel, :add
      update PackageChannel, :edit_package_channel, :edit
      destroy PackageChannel, :remove_package_channel, :remove

      create VersionEvent, :add_version_event, :add
      update VersionEvent, :edit_version_event, :edit
      destroy VersionEvent, :remove_version_event, :remove

      create CaseReference, :add_case_reference, :add
      update CaseReference, :edit_case_reference, :edit
      destroy CaseReference, :remove_case_reference, :remove

      create CaseCredit, :add_case_credit, :add
      update CaseCredit, :edit_case_credit, :edit
      destroy CaseCredit, :remove_case_credit, :remove

      create CaseWeakness, :add_case_weakness, :add
      destroy CaseWeakness, :remove_case_weakness, :remove

      create CaseImpact, :add_case_impact, :add
      update CaseImpact, :edit_case_impact, :edit
      destroy CaseImpact, :remove_case_impact, :remove

      create CaseMetric, :add_case_metric, :add
      update CaseMetric, :edit_case_metric, :edit
      destroy CaseMetric, :remove_case_metric, :remove

      create Proposal, :propose_case_title, :propose_title
      create Proposal, :propose_case_description, :propose_description
      create Proposal, :propose_case_workarounds, :propose_workarounds
      create Proposal, :propose_case_configurations, :propose_configurations
      create Proposal, :propose_case_solutions, :propose_solutions
      create Proposal, :propose_case_technical_analysis, :propose_technical_analysis
      create Proposal, :propose_case_proof_of_concept, :propose_proof_of_concept
      create Proposal, :propose_case_internal_notes, :propose_internal_notes
      create Proposal, :propose_case_discovery, :propose_discovery
      create Proposal, :propose_case_tlp, :propose_tlp
      create Proposal, :propose_case_planned_disclosure, :propose_planned_disclosure
      create Proposal, :propose_case_metric, :propose_metric
      create Proposal, :propose_case_metric_cvss, :propose_metric_cvss
      create Proposal, :propose_case_metric_scenario, :propose_metric_scenario
      create Proposal, :propose_case_date_public, :propose_date_public
      create Proposal, :propose_case_timeline, :propose_timeline
      create Proposal, :propose_case_cna_override, :propose_cna_override
      create Proposal, :propose_case_weakness, :propose_weakness
      create Proposal, :propose_case_impact, :propose_impact
      create Proposal, :propose_case_impact_description, :propose_impact_description
      create Proposal, :propose_case_reference, :propose_reference
      create Proposal, :propose_case_credit, :propose_credit
      create Proposal, :propose_case_affected_package, :propose_affected_package
      create Proposal, :propose_case_affected_package_change, :propose_affected_package_change
      create Proposal, :propose_case_package_channel_change, :propose_package_channel_change
      create Proposal, :propose_case_version_event_change, :propose_version_event_change
      create Proposal, :propose_case_reference_change, :propose_reference_change
      create Proposal, :propose_case_credit_change, :propose_credit_change
      create Proposal, :propose_case_otp_affected_package, :propose_otp_affected_package
      create Proposal, :propose_case_elixir_affected_package, :propose_elixir_affected_package
      create Proposal, :propose_case_gleam_affected_package, :propose_gleam_affected_package
      create Proposal, :propose_case_package_channel, :propose_package_channel
      create Proposal, :propose_case_version_event, :propose_version_event
      create Proposal, :propose_case_delete, :propose_delete
      update Proposal, :accept_case_proposal, :accept
      update Proposal, :decline_case_proposal, :decline
      update Proposal, :withdraw_case_proposal, :withdraw

      create Comment, :create_case_comment, :post
    end
  end

  paper_trail do
    include_versions? true
  end

  resources do
    resource Case do
      define :open_case, action: :open
      define :submit_vulnerability_report, action: :submit_report
      define :vulnerability_report_limit_reached?, action: :report_limit_reached
      define :submit_hex_vulnerability_report, action: :submit_report_from_hex
      define :open_case_from_github_advisory, action: :open_from_github_advisory
      define :submit_github_advisory, action: :submit_from_github_advisory

      define :open_case_from_github_advisory_attested,
        action: :open_from_github_advisory_attested

      define :report_case_to_github, action: :report_to_github
      define :adopt_cve_record, action: :adopt_cve_record
      define :list_cases, action: :list_cases
      define :get_case, action: :read, get_by: [:id]
      define :edit_case, action: :edit
      define :request_case_review, action: :request_review
      define :request_case_changes, action: :request_changes
      define :approve_case, action: :approve
      define :assign_case_cve_id, action: :assign_cve_id
      define :link_case_upstream_cve, action: :link_upstream_cve, args: [:cve_id]
      define :publish_case, action: :publish
      define :republish_case, action: :republish
      define :mark_case_published, action: :mark_published
      define :list_publishing_cases, action: :publishing
      define :reopen_case, action: :reopen
      define :close_case, action: :close
      define :refresh_case_derivation, action: :refresh_derivation
      define :list_drifted_cases, action: :list_drifted
      define :check_case_drift, action: :check_drift
      define :recheck_case_drift, action: :recheck_drift
      define :recheck_published_case_drift, action: :recheck_published_drift
      define :grant_case_access, action: :grant_access, args: [:strategy, :username]
      define :set_case_predisclosure_lists, action: :set_predisclosure_lists, args: [:list_ids]

      define :apply_case_proposal, action: :apply_proposal
      define :triage_case, action: :triage
      define :accept_case, action: :accept
      define :reject_case, action: :reject
      define :withdraw_case, action: :withdraw
      define :merge_case, action: :merge, args: [:into_case_id]
      define :list_merge_targets, action: :merge_targets, args: [:case_id]
      define :split_case, action: :split, args: [:source_case_id]
    end

    resource CaseReport

    resource VulnerabilityReport do
      define :list_vulnerability_reports, action: :list_reports
      define :get_vulnerability_report, action: :read, get_by: [:id]
      define :link_vulnerability_report_reporter, action: :link_reporter

      define :list_vulnerability_reports_for_reporter_handle,
        action: :for_reporter_handle,
        args: [:strategy, :username]
    end

    resource CaseAssignment do
      define :list_case_assignments, action: :read

      define :get_github_collaborator_assignment,
        action: :github_collaborator,
        args: [:case_id, :user_id],
        get?: true

      define :assign_case_user, action: :assign
      define :unassign_case_user, action: :unassign
      define :set_case_assignment_role, action: :set_role, args: [:role]
      define :enlist_case_poc, action: :enlist
    end

    resource CaseInvite do
      define :list_case_invites, action: :read
      define :invite_to_case, action: :invite
      define :withdraw_case_invite, action: :withdraw
      define :send_case_invite_email, action: :send_email
      define :list_case_invites_for_identity, action: :for_identity, args: [:strategy, :username]

      define :erase_hex_case_invites,
        action: :erase_hex_contact,
        args: [:username, {:optional, :email}],
        require_reference?: false,
        default_options: [
          bulk_options: [
            authorize_query?: false,
            notify?: true,
            return_errors?: true,
            strategy: :atomic
          ]
        ]
    end

    resource AffectedPackage do
      define :list_affected_packages, action: :read
      define :get_affected_package, action: :read, get_by: [:id]
      define :add_affected_package, action: :add
      define :add_otp_affected_package, action: :add_otp
      define :add_elixir_affected_package, action: :add_elixir
      define :add_gleam_affected_package, action: :add_gleam
      define :edit_affected_package, action: :edit
      define :remove_affected_package, action: :remove
      define :derive_affected_package, action: :derive
      define :note_affected_package_facts_changed, action: :note_facts_changed
      define :apply_affected_package_proposal, action: :apply_proposal
      define :apply_affected_package_proposal_insert, action: :apply_proposal_insert
      define :apply_affected_package_proposal_insert_otp, action: :apply_proposal_insert_otp
      define :apply_affected_package_proposal_insert_elixir, action: :apply_proposal_insert_elixir
      define :apply_affected_package_proposal_insert_gleam, action: :apply_proposal_insert_gleam
      define :apply_affected_package_proposal_delete, action: :apply_proposal_delete
    end

    resource PackageChannel do
      define :list_package_channels, action: :read
      define :get_package_channel, action: :read, get_by: [:id]
      define :add_package_channel, action: :add
      define :edit_package_channel, action: :edit
      define :remove_package_channel, action: :remove
      define :apply_package_channel_proposal, action: :apply_proposal
      define :apply_package_channel_proposal_insert, action: :apply_proposal_insert
      define :apply_package_channel_proposal_delete, action: :apply_proposal_delete
    end

    resource VersionEvent do
      define :list_version_events, action: :read
      define :add_version_event, action: :add
      define :edit_version_event, action: :edit
      define :remove_version_event, action: :remove
      define :apply_version_event_proposal, action: :apply_proposal
      define :apply_version_event_proposal_insert, action: :apply_proposal_insert
      define :apply_version_event_proposal_delete, action: :apply_proposal_delete
    end

    resource CaseReference do
      define :list_case_references, action: :read
      define :add_case_reference, action: :add
      define :edit_case_reference, action: :edit
      define :remove_case_reference, action: :remove
      define :apply_case_reference_proposal, action: :apply_proposal
      define :apply_case_reference_proposal_insert, action: :apply_proposal_insert
      define :apply_case_reference_proposal_delete, action: :apply_proposal_delete
    end

    resource CaseCredit do
      define :list_case_credits, action: :read
      define :add_case_credit, action: :add
      define :edit_case_credit, action: :edit
      define :remove_case_credit, action: :remove
      define :refresh_case_credit, action: :refresh
      define :claim_case_credit, action: :claim
      define :list_case_credits_for_identity, action: :for_identity, args: [:strategy, :username]
      define :apply_case_credit_proposal, action: :apply_proposal
      define :apply_case_credit_proposal_insert, action: :apply_proposal_insert
      define :apply_case_credit_proposal_delete, action: :apply_proposal_delete
    end

    resource CaseWeakness do
      define :list_case_weaknesses, action: :read
      define :add_case_weakness, action: :add
      define :remove_case_weakness, action: :remove
      define :apply_case_weakness_proposal_insert, action: :apply_proposal_insert
      define :apply_case_weakness_proposal_delete, action: :apply_proposal_delete
    end

    resource CaseImpact do
      define :list_case_impacts, action: :read
      define :add_case_impact, action: :add
      define :edit_case_impact, action: :edit
      define :remove_case_impact, action: :remove
      define :apply_case_impact_proposal, action: :apply_proposal
      define :apply_case_impact_proposal_insert, action: :apply_proposal_insert
      define :apply_case_impact_proposal_delete, action: :apply_proposal_delete
    end

    resource CaseMetric do
      define :list_case_metrics, action: :read
      define :add_case_metric, action: :add
      define :edit_case_metric, action: :edit
      define :remove_case_metric, action: :remove
      define :apply_case_metric_proposal, action: :apply_proposal
      define :apply_case_metric_proposal_insert, action: :apply_proposal_insert
      define :apply_case_metric_proposal_delete, action: :apply_proposal_delete
    end

    resource Proposal do
      # Internal generic entry point (private action) for the LiveView's
      # projection-diff engine and tests; not exposed on MCP/GraphQL.
      define :create_case_proposal, action: :propose

      define :propose_title, action: :propose_title
      define :propose_description, action: :propose_description
      define :propose_workarounds, action: :propose_workarounds
      define :propose_configurations, action: :propose_configurations
      define :propose_solutions, action: :propose_solutions
      define :propose_technical_analysis, action: :propose_technical_analysis
      define :propose_proof_of_concept, action: :propose_proof_of_concept
      define :propose_internal_notes, action: :propose_internal_notes
      define :propose_discovery, action: :propose_discovery
      define :propose_tlp, action: :propose_tlp
      define :propose_planned_disclosure, action: :propose_planned_disclosure
      define :propose_metric, action: :propose_metric
      define :propose_metric_cvss, action: :propose_metric_cvss
      define :propose_metric_scenario, action: :propose_metric_scenario
      define :propose_date_public, action: :propose_date_public
      define :propose_timeline, action: :propose_timeline
      define :propose_cna_override, action: :propose_cna_override
      define :propose_weakness, action: :propose_weakness
      define :propose_impact, action: :propose_impact
      define :propose_impact_description, action: :propose_impact_description
      define :propose_reference, action: :propose_reference
      define :propose_credit, action: :propose_credit
      define :propose_affected_package, action: :propose_affected_package
      define :propose_affected_package_change, action: :propose_affected_package_change
      define :propose_package_channel_change, action: :propose_package_channel_change
      define :propose_version_event_change, action: :propose_version_event_change
      define :propose_reference_change, action: :propose_reference_change
      define :propose_credit_change, action: :propose_credit_change
      define :propose_otp_affected_package, action: :propose_otp_affected_package
      define :propose_elixir_affected_package, action: :propose_elixir_affected_package
      define :propose_gleam_affected_package, action: :propose_gleam_affected_package
      define :propose_package_channel, action: :propose_package_channel
      define :propose_version_event, action: :propose_version_event
      define :propose_delete, action: :propose_delete

      define :read_case_proposals, action: :read
      define :list_case_proposals, action: :list_for_case, args: [:case_id]
      define :list_open_case_proposals, action: :list_open_for_case, args: [:case_id]
      define :get_case_proposal, action: :read, get_by: :id
      define :accept_case_proposal, action: :accept
      define :decline_case_proposal, action: :decline
      define :withdraw_case_proposal, action: :withdraw
      define :supersede_case_proposal, action: :supersede
    end

    resource GitHubAdvisoryLink do
      define :list_github_advisory_links, action: :read
      define :get_github_advisory_link, action: :read, get_by: [:id]
      define :link_github_advisory, action: :link
      define :link_github_advisory_attested, action: :link_attested
      define :record_github_advisory_link, action: :record
      define :refresh_github_advisory_link, action: :refresh
      define :refresh_github_advisory_attested, action: :refresh_attested, args: [:advisory]
      define :pull_github_advisory, action: :pull, args: [:fields]
      define :push_github_advisory, action: :push, args: [:fields]
      define :add_github_advisory_collaborator, action: :add_collaborator, args: [:user_id]
      define :unlink_github_advisory, action: :unlink
      define :sync_github_advisory, action: :sync_from_github
    end

    resource GitHubManualRequest do
      define :get_github_manual_request, action: :read, get_by: [:id]
      define :prepare_manual_link, action: :prepare_link, args: [:case_id, :advisory_url]
      define :prepare_manual_open, action: :prepare_open, args: [:advisory_url]
      define :name_github_manual_request_case, action: :name_case, args: [:case_id]
      define :prepare_manual_refresh, action: :prepare_refresh, args: [:link_id]
      define :prepare_manual_pull, action: :prepare_pull, args: [:link_id, :fields]
      define :prepare_manual_push, action: :prepare_push, args: [:link_id, :fields]

      define :prepare_manual_add_collaborator,
        action: :prepare_add_collaborator,
        args: [:link_id, :user_id]

      define :prepare_manual_report,
        action: :prepare_report,
        args: [:case_id, :owner, :repo, :description]

      define :locate_github_manual_request, action: :locate, get_by: [:id]
      define :fetch_github_manual_request, action: :fetch, args: [:token]
      define :complete_github_manual_request, action: :complete, args: [:token, :answer]
    end

    resource Comment do
      define :list_case_comments_all, action: :read
      define :get_case_comment, action: :read, get_by: [:id]
      define :post_case_comment, action: :post
      define :case_comment_limits_reached, action: :limits_reached
      define :post_case_triage_recommendation, action: :post_triage_recommendation
      define :list_case_comments, action: :list_for_case, args: [:case_id]
      define :sync_case_comment_from_github, action: :sync_from_github
      define :claim_case_comment, action: :claim_for_identity

      define :list_case_comments_for_github_login,
        action: :for_github_login,
        args: [:strategy, :username]
    end

    resource Attachment do
      define :get_attachment, action: :read, get_by: [:id]
      define :list_comment_attachments, action: :for_comment, args: [:comment_id]
      define :list_report_attachments, action: :for_report, args: [:vulnerability_report_id]
    end

    resource CommentReaction do
      define :list_case_comment_reactions, action: :read
      define :react_to_case_comment, action: :react
      define :take_back_case_comment_reaction, action: :unreact
    end
  end
end
