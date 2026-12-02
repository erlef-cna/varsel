# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts do
  @moduledoc false
  use Ash.Domain,
    otp_app: :varsel,
    extensions: [AshAdmin.Domain, AshAi, AshGraphql.Domain, AshPaperTrail.Domain]

  alias Varsel.Accounts.User

  admin do
    show? true
  end

  tools do
    tool :list_users, User, :read
    tool :update_user, User, :update
    tool :set_user_role, User, :set_role
  end

  graphql do
    queries do
      list User, :list_users, :read
    end

    mutations do
      update User, :update_user, :update
      update User, :set_user_role, :set_role
    end
  end

  paper_trail do
    include_versions? true
  end

  resources do
    resource Varsel.Accounts.ApiKey do
      define :list_api_keys, action: :read
      define :create_api_key, action: :create
      define :revoke_api_key, action: :destroy
    end

    resource Varsel.Accounts.Token do
      define :list_sessions, action: :list_sessions, args: [:subject]
    end

    resource User do
      define :list_users, action: :read
      define :search_users, action: :search, args: [:query]
      define :update_user, action: :update
      define :set_user_role, action: :set_role, args: [:role]
      define :get_user_by_subject, action: :get_by_subject, args: [:subject]
      # The OAuth 2.1 access token's `sub` is a bare user id, not an
      # AshAuthentication subject string; `VarselWeb.GraphqlSocket` resolves it
      # to the actor the way `BearerPlug` does on the HTTP surface.
      define :get_user_by_id, action: :read, get_by: [:id]
      define :sign_in_user_with_api_key, action: :sign_in_with_api_key, args: [:api_key]
      define :register_user_with_github, action: :register_with_github
      define :register_user_with_hex, action: :register_with_hex

      # Gated the same way the action is; see `Varsel.Accounts.Strategy.Mock`.
      if Mix.env() in ~w(dev test)a do
        define :register_user_with_mock, action: :register_with_mock
      end

      define :set_user_notification_email, action: :set_notification_email
      define :reconcile_user_notification_email, action: :reconcile_notification_email
      define :update_user_notification_settings, action: :update_notification_settings
      define :set_user_credit, action: :set_credit
      define :delete_user, action: :destroy
      define :merge_user_into, action: :merge_into, args: [:into_id]
      define :sync_github_installations, action: :sync_github_installations
      define :log_out_user_everywhere, action: :log_out_everywhere
    end

    resource Varsel.Accounts.UserIdentity do
      define :unlink_provider, action: :destroy
      define :refresh_github_access_token, action: :refresh_access_token
      define :list_poc_github_handles, action: :poc_github_handles

      define :get_identity_for_handle,
        action: :for_handle,
        args: [:strategy, :username],
        get?: true,
        not_found_error?: false
    end

    resource Varsel.Accounts.OauthClient do
      define :list_authorized_oauth_clients, action: :authorized
      define :revoke_oauth_client_access, action: :revoke_access
    end

    resource Varsel.Accounts.OauthAuthorizationCode do
      define :delete_oauth_authorization_code, action: :destroy
    end

    resource Varsel.Accounts.OauthRefreshToken do
      define :revoke_oauth_refresh_token, action: :revoke
      define :live_oauth_refresh_chain, action: :live_chain, args: [:chain_id]
    end

    resource Varsel.Accounts.OauthConsent do
      define :withdraw_oauth_consent, action: :destroy
    end
  end
end
