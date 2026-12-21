# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.User do
  @moduledoc false

  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Accounts,
    data_layer: AshPostgres.DataLayer,
    authorizers: [Ash.Policy.Authorizer],
    notifiers: [Ash.Notifier.PubSub, Varsel.Accounts.Notifiers.DisconnectSockets],
    extensions: [
      AshAuthentication,
      Varsel.Accounts.Strategy.Github,
      Varsel.Accounts.Strategy.Hex,
      # Always available; only the `mock do` block below is dev-only, so the
      # provider exists nowhere else.
      Varsel.Accounts.Strategy.Mock,
      AshPaperTrail.Resource,
      AshGraphql.Resource,
      AshAdmin.Resource,
      AshOban
    ]

  alias AshAuthentication.Checks.AshAuthenticationInteraction
  alias AshOban.Checks.AshObanInteraction
  alias Varsel.Accounts.Signals
  alias Varsel.Accounts.User.Changes.ApplyProviderProfile
  alias Varsel.Accounts.User.Changes.RepointToMergeTarget
  alias Varsel.Accounts.User.Changes.ResolveOauthIdentity
  alias Varsel.Accounts.User.Changes.RevokeTokens
  alias Varsel.Accounts.User.Changes.SyncGitHubInstallations
  alias Varsel.Accounts.User.Role
  alias Varsel.Accounts.UserIdentity
  alias Varsel.Cases.GitHubManualRequest
  alias Varsel.Cases.Proposal
  alias Varsel.Notifications.EmailMode
  alias Varsel.Notifications.Notification
  alias Varsel.Notifications.Preference

  # Read while compiling, never at runtime — Mix is absent from a release.
  @mock_login? Mix.env() in ~w(dev test)a

  admin do
    actor? true
  end

  graphql do
    type :user
  end

  field_policies do
    field_policy_bypass :*, AshAuthenticationInteraction do
      authorize_if always()
    end

    # The notification fan-out and email/digest workers need role, address and
    # preference fields; they read through the Oban bypass (see the read
    # policy), so grant it every field too.
    field_policy_bypass :*, AshObanInteraction do
      authorize_if always()
    end

    # Whoever can read the row may see the display name, the credit the
    # person asked for (it is public attribution once used), and whether the
    # account still exists in its own right or has been merged away.
    field_policy [
      :name,
      :github_username,
      :hex_username,
      :display_name,
      :avatar_url,
      :credit_name,
      :credit_organization,
      :credit_display_name
    ] do
      authorize_if always()
    end

    # Everything else is POC, self, or console only. The reconcile that runs after an
    # identity write reads the address and the identities' emails with no
    # actor; its stamped provenance admits it (see the read policies).
    field_policy [
      :notification_email,
      :identity_emails,
      :notification_email_mode,
      :notification_preferences
    ] do
      authorize_if actor_attribute_equals(:system, :release_console)
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(id == ^actor(:id))
      authorize_if accessing_from(UserIdentity, :user)
      authorize_if accessing_from(GitHubManualRequest, :user)
    end

    field_policy :role do
      authorize_if actor_attribute_equals(:system, :release_console)
      authorize_if actor_attribute_equals(:system, :case_roles)
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(id == ^actor(:id))
      authorize_if accessing_from(UserIdentity, :user)
      authorize_if accessing_from(GitHubManualRequest, :user)
    end
  end

  authentication do
    add_ons do
      log_out_everywhere do
        apply_on_password_change? true
      end
    end

    tokens do
      enabled? true
      token_resource Varsel.Accounts.Token
      signing_secret Varsel.Secrets
      token_lifetime {2, :days}
      store_all_tokens? true
      require_token_presence_for_authentication? true
    end

    strategies do
      varsel_github do
        client_id Varsel.Secrets
        redirect_uri Varsel.Secrets
        client_secret Varsel.Secrets
        identity_resource UserIdentity
        # A provider is linked to an account from an authenticated session,
        # never by presenting a matching email — not even a verified one, which
        # the strategy would otherwise trust by default. Reaching an existing
        # account this way requires only control of an address, so possession
        # of the account itself has to be proven instead.
        trust_email_verified? false
        on_untrusted_email_match :reject
      end

      # Hex.pm is plain OAuth2 rather than OIDC, so its endpoints and profile
      # mapping live in `Varsel.Accounts.Strategy.Hex`, which also refuses to
      # match a sign-in to an existing account by email — hex.pm never asserts
      # that an address is verified. `base_url` is configured because hex.pm
      # is self-hostable.
      hex do
        client_id Varsel.Secrets
        redirect_uri Varsel.Secrets
        client_secret Varsel.Secrets
        base_url Varsel.Secrets
        identity_resource UserIdentity
      end

      # Local development has no OAuth app to talk to, so this one asks which
      # role you want instead of asking a provider who you are. Otherwise an
      # ordinary provider — see `Varsel.Accounts.Strategy.Mock`.
      if @mock_login? do
        mock do
          identity_resource UserIdentity
        end
      end

      api_key do
        api_key_relationship :valid_api_keys
      end
    end
  end

  postgres do
    table "users"
    repo Varsel.Repo

    custom_indexes do
      index ["name gin_trgm_ops"], name: "users_name_trgm_index", using: "gin"

      index ["(notification_email::text) gin_trgm_ops"],
        name: "users_notification_email_trgm_index",
        using: "gin"
    end
  end

  paper_trail do
    change_tracking_mode :changes_only
    ignore_attributes [:inserted_at, :updated_at, :notification_email]
    ignore_actions [:sync_github_installations]

    only_when_changed? true
    store_action_name? true
    # Accounts are really deleted, so a version cannot point at its source row.
    # The id stays on the version either way, which is what the trail needs.
    reference_source? false
    belongs_to_actor :user, __MODULE__, domain: Varsel.Accounts

    version_extensions extensions: [
                         Varsel.Accounts.VersionActorReference,
                         Varsel.AuditTrail.VersionRetention
                       ]
  end

  oban do
    triggers do
      trigger :sync_github_installations do
        action :sync_github_installations

        where expr(
                exists(identities, strategy == "github") and
                  (is_nil(github_installations_synced_at) or
                     github_installations_synced_at < ago(1, :hour))
              )

        worker_module_name Varsel.Accounts.User.SyncGitHubInstallationsWorker
        scheduler_module_name Varsel.Accounts.User.SyncGitHubInstallationsScheduler
        queue :github_sync
        max_attempts 3
        scheduler_cron "*/15 * * * *"
        worker_opts unique: [period: :infinity, states: :incomplete, keys: [:primary_key]]
      end
    end
  end

  actions do
    read :read do
      primary? true
      description "Lists users."

      pagination offset?: true,
                 keyset?: true,
                 countable: :by_default,
                 default_limit: 25,
                 required?: false
    end

    read :search do
      description """
      Lists the users whose name, provider handle or, for an actor who may see
      it, notification email matches the query, best match first. Every user
      without a query.
      """

      argument :query, :ci_string, allow_nil?: true

      argument :exclude_ids, {:array, :uuid} do
        allow_nil? false
        default []
      end

      filter expr(id not in ^arg(:exclude_ids))
      prepare Varsel.Accounts.User.Preparations.Search

      pagination offset?: true,
                 countable: :by_default,
                 default_limit: 25,
                 required?: false
    end

    read :get_by_subject do
      description "Get a user by the subject claim in a JWT"
      argument :subject, :string, allow_nil?: false
      get? true
      prepare AshAuthentication.Preparations.FilterBySubject
    end

    read :sign_in_with_api_key do
      description "Signs a user in by verifying a presented personal API key."
      argument :api_key, :string, allow_nil?: false, sensitive?: true
      prepare AshAuthentication.Strategy.ApiKey.SignInPreparation
    end

    create :register_with_github do
      description "Registers or updates a user from a GitHub OAuth sign-in."
      # One of several provider creates, and the one anything asking for "the"
      # create should get.
      primary? true
      argument :user_info, :map, allow_nil?: false
      argument :oauth_tokens, :map, allow_nil?: false, sensitive?: true
      upsert? true
      # No `upsert_identity`, so Ash upserts on the primary key — and only
      # ResolveOauthIdentity sets it, from the identity row that names the
      # account. Nothing about an address decides who signs in.
      upsert_fields [:name]

      change AshAuthentication.GenerateTokenChange
      change ApplyProviderProfile

      # Last: it settles which account this is, and must not be undone by a
      # change that seeds from what the provider said.
      change ResolveOauthIdentity
    end

    create :register_with_hex do
      description "Registers or updates a user from a Hex.pm OAuth sign-in."
      argument :user_info, :map, allow_nil?: false
      argument :oauth_tokens, :map, allow_nil?: false, sensitive?: true
      upsert? true
      # As above: the primary key, set from the identity row.
      upsert_fields [:name]

      change AshAuthentication.GenerateTokenChange
      change ApplyProviderProfile

      # Last: it settles which account this is, and must not be undone by a
      # change that seeds from what the provider said.
      change ResolveOauthIdentity
    end

    update :set_notification_email do
      description "Sets the account's notification email to one a linked provider reported."
      accept [:notification_email]
      # Checking the address against the linked identities needs to read them.
      require_atomic? false

      change Varsel.Accounts.User.Changes.ValidateNotificationEmailIsLinked
    end

    update :reconcile_notification_email do
      description "Re-points the notification email after an identity change left it unattested."
      accept [:notification_email]
    end

    update :update_notification_settings do
      description "Sets the account's per-kind notification preferences and email delivery mode."
      accept [:notification_email_mode, :notification_preferences]
      require_atomic? false

      validate Varsel.Accounts.User.Validations.UniquePreferenceKinds
    end

    update :update do
      description "Updates a user's own editable profile fields (name)."
      # Role is intentionally NOT accepted here: :update is self-editable
      # (see the policy below), and accepting role would let a non-POC
      # self-promote. Role changes go through :set_role, which is POC-only.
      accept [:name]
      primary? true
    end

    update :set_role do
      description "Sets a user's role. Restricted to POCs and the release console."
      accept [:role]

      emit Signals, :role_changed, fields: [user_id: :id]
    end

    update :set_credit do
      description "Sets the name and organization the user asks to be credited as."
      accept [:credit_name, :credit_organization]
    end

    destroy :destroy do
      description "Deletes an account, keeping what it wrote."
      primary? true
      # Revoking the tokens reads them first.
      require_atomic? false

      # What the account *was* — its providers, API keys, the case
      # assignments only it could act on, and its reactions to comments — goes
      # with it, by cascade. What it *wrote* stays and loses its author:
      # comments, proposals, reports and credits nilify, because a discussion
      # does not stop being a discussion when one participant leaves.
      # Paper-trail versions keep the raw id (the foreign key is dropped), so
      # the audit trail can still say which account made a change after the
      # account is gone.
      #
      # Tokens are the exception to the cascade: they are keyed by subject
      # rather than by a foreign key, so nothing removes them on their own.
      change RevokeTokens
    end

    destroy :merge_into do
      description "Hands everything that references this account to another account, then deletes it."
      require_atomic? false

      argument :into_id, :uuid, allow_nil?: false

      change RepointToMergeTarget
      change RevokeTokens
    end

    update :sync_github_installations do
      description """
      Replaces the installations of the GitHub App that the account's own
      GitHub token reaches with the ones GitHub lists now. Stores each of
      those installations, and adds the repositories of a selective one that
      the token lists. It never removes a repository: the token lists only
      the repositories the person can access, so only the App's own sync
      removes them.
      """

      accept []
      require_atomic? false

      change SyncGitHubInstallations
    end

    if @mock_login? do
      create :register_with_mock do
        description "Dev-only: registers or signs in the dummy account for a role."
        argument :user_info, :map, allow_nil?: false
        argument :oauth_tokens, :map, allow_nil?: false, sensitive?: true
        # Only on the way in: signing in again does not put back a role the
        # console has since changed, exactly as a real provider would not.
        argument :role, Role, allow_nil?: true

        upsert? true
        upsert_fields [:name]

        change AshAuthentication.GenerateTokenChange
        change ApplyProviderProfile
        change set_attribute(:role, arg(:role), new?: true)
        change ResolveOauthIdentity
      end
    end
  end

  policies do
    bypass AshAuthenticationInteraction do
      authorize_if always()
    end

    # The notification fan-out worker lists POCs and assigned users to notify
    # them, the email/digest workers read a recipient's address and
    # preferences, and the GitHub installation sync reads and stamps the
    # person it syncs; none of these have an actor, so they authorize through
    # this bypass.
    bypass AshObanInteraction do
      authorize_if always()
    end

    # Nothing about a user is public: a read needs someone to be asking, and
    # the read policy below then narrows to what that someone may see. Scoped
    # to reads so an action no policy names is forbidden by default rather than
    # granted to any signed-in user.
    policy action_type(:read) do
      access_type :strict
      authorize_if actor_present()
      # The notification-email reconcile reads mid-sign-in, when there is no
      # actor yet; it stamps this provenance itself, as the catalog syncs do.
      authorize_if accessing_from(UserIdentity, :user)
    end

    policy action_type(:read) do
      authorize_if actor_attribute_equals(:system, :release_console)
      # The credit resolution reads the account a handle names for the credit
      # it asked for (`Varsel.Cases.CaseCredit.Changes.ResolveCreditedUser`).
      authorize_if actor_attribute_equals(:system, :identity_claim)
      # The case-role default reads the role of the user being assigned
      # (`Varsel.Cases.CaseAssignment.Changes.CoordinatorForStaff`).
      authorize_if actor_attribute_equals(:system, :case_roles)
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(id == ^actor(:id))
      # Users are also visible when loaded through a row the actor can read
      # (report reporter, proposal/comment authors, reactors, case workers/credits) —
      # the parent's own policy decided visibility, and the field policies
      # below restrict non-POC viewers to the display name.
      authorize_if accessing_from(Varsel.Cases.VulnerabilityReport, :reporter)
      authorize_if accessing_from(Proposal, :author)
      authorize_if accessing_from(Proposal, :resolved_by)
      authorize_if accessing_from(Varsel.Cases.Comment, :author)
      authorize_if accessing_from(Varsel.Cases.CommentReaction, :user)
      authorize_if accessing_from(Varsel.Cases.CaseAssignment, :user)
      authorize_if accessing_from(Varsel.Cases.CaseCredit, :user)
      authorize_if accessing_from(UserIdentity, :user)
      # A manual GitHub request's answer is recorded as the POC who prepared
      # it (`Varsel.Cases.GitHubManualRequest.Changes.RecordAnswer`), so its
      # role has to load too.
      authorize_if accessing_from(GitHubManualRequest, :user)
    end

    policy action(:update) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(id == ^actor(:id))
    end

    # The console grant is how a deployment's first POC comes to be: setting a
    # role otherwise requires a POC, which the first one has nobody to be.
    policy action(:set_role) do
      authorize_if actor_attribute_equals(:system, :release_console)
      authorize_if actor_attribute_equals(:role, :poc)
    end

    # Nobody picks anyone else's address, POCs included: the choice is between
    # the addresses that user's own providers reported, and it decides where
    # their mail goes.
    policy action(:set_notification_email) do
      authorize_if expr(id == ^actor(:id))
    end

    # Notification preferences are self-only, POCs included: nobody else
    # decides what mail a user wants.
    policy action(:update_notification_settings) do
      authorize_if expr(id == ^actor(:id))
    end

    # How a person wants to be credited is theirs to say. A credit on a case
    # is the case's, and whoever edits the case may still spell it differently.
    policy action(:set_credit) do
      authorize_if expr(id == ^actor(:id))
    end

    # A person may refresh where the app can act for them.
    policy action(:sync_github_installations) do
      authorize_if expr(id == ^actor(:id))
    end

    # Written only by the reconcile that follows an identity upsert or unlink
    # (`Varsel.Accounts.UserIdentity.Changes.ReconcileUserNotificationEmail`),
    # which stamps this provenance itself. No caller reaches it directly.
    policy action(:reconcile_notification_email) do
      authorize_if accessing_from(UserIdentity, :user)
    end

    # Your own account, or a POC removing someone from the team — the same
    # reach `:set_role` already grants, including over other POCs.
    policy action(:destroy) do
      authorize_if actor_attribute_equals(:role, :poc)
      authorize_if expr(id == ^actor(:id))
    end

    # Moving a provider between accounts hands over the way in, so no session
    # decides it: only an operator with a shell on the release.
    policy action(:merge_into) do
      authorize_if actor_attribute_equals(:system, :release_console)
    end
  end

  pub_sub do
    module VarselWeb.Endpoint
    prefix "user"

    # A single stable topic ("user:all") that the user-management LiveView
    # subscribes to, so any change to any user (registration, role change)
    # re-runs its list query. Actor-scoped topics aren't needed: only POCs
    # can view the list, and the query itself re-applies authorization.
    publish_all :create, ["all"]
    publish_all :update, ["all"], except: [:sync_github_installations]
    publish_all :destroy, ["all"]

    # The person's own account settings show what the sync found, whichever
    # run of it found it.
    publish :sync_github_installations, ["github_installations", :id]
  end

  attributes do
    uuid_primary_key :id

    # Seeded from the first provider to report one and thereafter chosen by the
    # user from their linked identities' emails (see :set_notification_email), so it
    # is never re-pointed by a later sign-in *while a linked identity still
    # reports it* — once none does, the reconcile on identity writes falls back
    # to an address one still reports (see ReconcileUserNotificationEmail).
    # Nil for accounts whose providers reported no address.
    # Case-insensitive so the unique identity below actually holds: otherwise
    # two accounts could claim the same address by capitalising it
    # differently, and neither this nor the check against the addresses a
    # user's providers reported would notice.
    attribute :notification_email, Ash.Type.CiString do
      constraints max_length: 254
      public? true
      allow_nil? true
    end

    attribute :name, :string do
      constraints max_length: 255
      public? true
      allow_nil? true
    end

    attribute :role, Role do
      public? true
      allow_nil? true
    end

    attribute :credit_name, :string do
      description "The name the user asks to be credited as; the display name when unset."
      constraints max_length: 4096
      public? true
      allow_nil? true
    end

    attribute :credit_organization, :string do
      description "The affiliation the user asks to be credited with."
      constraints max_length: 4096
      public? true
      allow_nil? true
    end

    attribute :notification_email_mode, EmailMode do
      description "Whether requested notification emails go out immediately or as a daily digest."
      allow_nil? false
      default :immediate
      public? true
    end

    attribute :notification_preferences, {:array, Preference} do
      description "Per-kind in-app/email opt-in. A kind absent here defaults to both channels on."
      constraints max_length: 100
      allow_nil? false
      default []
      public? true
    end

    attribute :github_installations_synced_at, :utc_datetime_usec do
      description "When the installations of the GitHub App that the account's GitHub token reaches were last synced."
      allow_nil? true
      public? false
    end

    create_timestamp :inserted_at
    update_timestamp :updated_at
  end

  relationships do
    has_many :valid_api_keys, Varsel.Accounts.ApiKey do
      filter expr(valid)
    end

    has_many :notifications, Notification do
      public? false
    end

    # The linked OAuth providers. Their emails are the candidates a user may
    # choose their primary email from.
    has_many :identities, UserIdentity do
      public? false
      destination_attribute :user_id
    end

    has_many :predisclosure_list_subscriptions, Varsel.Predisclosure.ListSubscriber do
      public? false
    end
  end

  signals_in do
    from Signals do
      # Unique by person, so a second sign-in adds no job while one is pending.
      on :github_identity_linked, :sync_github_installations,
        get_by: [id: :user_id],
        delivery: {AshOban.Signals, queue: :github_sync, unique: [keys: [:user_id]]}
    end
  end

  calculations do
    # The name a user is shown under, and the order the console lists them in.
    # Both live in the query rather than the LiveView so a page of users is
    # sorted against the whole table, not just the rows already loaded.
    calculate :display_name,
              :string,
              expr(coalesce([name, hex_username, github_username, "user"])) do
      public? true
    end

    calculate :credit_display_name, :string, expr(coalesce([credit_name, display_name])) do
      public? true
    end

    # Points of contact lead a list, then supporters, then everyone else.
    calculate :role_rank,
              :integer,
              expr(
                cond do
                  role == :poc -> 0
                  role == :supporter -> 1
                  true -> 2
                end
              )

    calculate :hex_username,
              :string,
              expr(min(identities, field: :username, filter: expr(strategy == "hex"))) do
      public? true
    end

    calculate :github_username,
              :string,
              expr(min(identities, field: :username, filter: expr(strategy == "github"))) do
      public? true
    end

    calculate :identity_emails, {:array, :string}, expr(list(identities, field: :email)) do
      public? true
    end

    # GitHub serves an avatar straight off the profile URL, so a linked GitHub
    # account is the best picture we have. Otherwise fall back to Gravatar,
    # keyed on the notification address — which is what hex.pm itself does, and
    # hex publishes no avatar of its own. `d=mp` yields a neutral silhouette
    # rather than a 404 when the address has no Gravatar, so the <img> always
    # resolves.
    calculate :avatar_url,
              :string,
              expr(
                coalesce([
                  "https://github.com/" <> github_username <> ".png",
                  "https://www.gravatar.com/avatar/" <>
                    md5(string_downcase(string_trim(notification_email))) <> "?d=mp"
                ])
              ) do
      public? true
    end
  end

  identities do
    # Two accounts cannot ask for mail at the same address.
    identity :unique_notification_email, [:notification_email]
  end
end
