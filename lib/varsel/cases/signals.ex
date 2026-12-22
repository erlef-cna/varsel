# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Signals do
  @moduledoc """
  The signals that cases emit for other parts of Varsel to react to.
  """

  use Ash.Signals

  signals do
    signal :report_submitted do
      description "A vulnerability report arrived, from a reporter here or from hex.pm, and opened a case."
      argument :case_id, :uuid, allow_nil?: false

      argument :actor_id, :uuid, description: "The user who submitted the report, when a user did."
    end

    signal :case_closed do
      description "A case reached its terminal state and will result in no published CVE."
      argument :case_id, :uuid, allow_nil?: false
    end

    signal :case_merged do
      description "A case not accepted yet was merged into another case that covers the same finding."
      argument :case_id, :uuid, allow_nil?: false, description: "The case that was merged."
      argument :into_case_id, :uuid, allow_nil?: false, description: "The case that takes over."
    end

    signal :proposal_target_destroyed do
      description "A row that proposals address was deleted."
      argument :target_id, :uuid, allow_nil?: false

      argument :driving_proposal_id, :uuid,
        description: "The accepted :delete proposal that drove the destroy, which is not orphaned."
    end

    signal :proposal_accepted do
      description "A proposal was accepted and applied to its target."
      argument :proposal_id, :uuid, allow_nil?: false
      argument :case_id, :uuid, allow_nil?: false
      argument :operation, Varsel.Cases.Proposal.Operation, allow_nil?: false
      argument :target, Varsel.Cases.Proposal.Target, allow_nil?: false
      argument :target_id, :uuid
      argument :field_name, :string
    end

    signal :package_facts_changed do
      description "A channel or boundary fact of an affected package was written or removed."
      argument :affected_package_id, :uuid, allow_nil?: false
    end

    signal :review_requested do
      description "A drafted case was marked ready for POC review."
      argument :case_id, :uuid, allow_nil?: false
      argument :actor_id, :uuid, description: "The user who asked for review, when a user did."
    end

    signal :case_published do
      description "A case's CVE record reached MITRE and the case is published."
      argument :case_id, :uuid, allow_nil?: false
      argument :actor_id, :uuid, description: "The user who marked it published, when a user did."
    end

    signal :record_drifted do
      description "A drift check found a published case drifted, blocked or uncheckable, and the previous check found it in sync or had not run."
      argument :case_id, :uuid, allow_nil?: false
    end

    signal :disclosure_overdue do
      description "The planned disclosure date of an unpublished case passed more than 8 hours ago."
      argument :case_id, :uuid, allow_nil?: false
    end

    signal :github_advisory_concluded do
      description "The GitHub advisory linked to a case was closed or published."
      argument :case_id, :uuid, allow_nil?: false

      argument :state, Varsel.Cases.GitHubAdvisory.State,
        allow_nil?: false,
        description: "The advisory's new state: closed or published."
    end

    signal :planned_disclosure_changed do
      description "Someone changed or cleared the planned disclosure date of a case."
      argument :case_id, :uuid, allow_nil?: false
    end

    signal :comment_posted do
      description "A comment was written on a case, here or on its linked GitHub advisory."
      argument :case_id, :uuid, allow_nil?: false

      argument :actor_id, :uuid,
        description: "The user who wrote the comment, or nil for a GitHub comment whose login no account holds."
    end

    signal :users_mentioned do
      description "A comment written on a case mentioned users by name."
      argument :case_id, :uuid, allow_nil?: false

      argument :user_ids, {:array, :uuid} do
        description "The users the comment mentions."
        allow_nil? false
      end

      argument :actor_id, :uuid, description: "The user who wrote the comment."
    end

    signal :proposal_opened do
      description "A proposal was opened on a case."
      argument :case_id, :uuid, allow_nil?: false
      argument :actor_id, :uuid, description: "The user who proposed, when a user did."
    end

    signal :case_shared do
      description "A pre-disclosure list made a case visible to users: the case went on the list, or the users joined it."
      argument :case_id, :uuid, allow_nil?: false

      argument :user_ids, {:array, :uuid} do
        description "The subscribers who now see the case."
        allow_nil? false
      end

      argument :actor_id, :uuid, description: "The POC who shared the case or added the subscriber."
    end

    signal :case_assigned do
      description "A user was granted access to a case they did not have."
      argument :case_id, :uuid, allow_nil?: false
      argument :user_id, :uuid, allow_nil?: false
      argument :actor_id, :uuid, description: "The user who granted the access, when a user did."
    end

    signal :poc_acted do
      description "A POC wrote to a case, commented, decided, invited or moved it through its lifecycle."
      argument :case_id, :uuid, allow_nil?: false
      argument :user_id, :uuid, allow_nil?: false, description: "The POC who acted."
    end
  end
end
