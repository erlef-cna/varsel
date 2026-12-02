# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

# credo:disable-for-this-file AshCredo.Check.Design.MissingCodeInterface
# Driven entirely by the OAuth2 server extension; no code interface is called.
defmodule Varsel.Accounts.OauthClient do
  @moduledoc false
  use Ash.Resource,
    otp_app: :varsel,
    domain: Varsel.Accounts,
    data_layer: AshPostgres.DataLayer,
    authorizers: [Ash.Policy.Authorizer],
    extensions: [AshAuthentication.Oauth2Server.ClientResource]

  postgres do
    table "oauth_clients"
    repo Varsel.Repo
  end

  actions do
    read :read do
      description "List and read registered OAuth clients."
      primary? true
    end

    destroy :destroy do
      description "Delete a registered OAuth client."
      primary? true
    end

    create :register do
      description "Register a new OAuth client via dynamic client registration."
      primary? true

      accept [
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope
      ]
    end

    update :touch do
      description "Record the current time as the client's last-used timestamp."
      primary? true

      accept []
      change atomic_update(:last_used_at, expr(now()))
    end

    read :authorized do
      description """
      The clients that hold access for the acting user: a consent the user
      gave, or a refresh token that still works.
      """

      prepare build(sort: [client_name: :asc], load: [:consents, :live_refresh_tokens])
    end

    update :revoke_access do
      description """
      Withdraws everything the client holds for the acting user: revokes the
      refresh tokens, deletes the consent, and deletes the authorization
      codes not yet exchanged. An access token already issued works until it
      expires.
      """

      accept []
      require_atomic? false

      change Varsel.Accounts.OauthClient.Changes.RevokeAccess
    end

    create :register_cimd do
      description "Register a new OAuth client via CIMD."

      upsert? true
      upsert_identity :by_cimd_url

      accept [
        :cimd_url,
        :client_name,
        :redirect_uris,
        :grant_types,
        :response_types,
        :token_endpoint_auth_method,
        :scope
      ]
    end
  end

  policies do
    bypass AshAuthentication.Checks.AshAuthenticationInteraction do
      authorize_if always()
    end

    # A user sees and withdraws what a client holds for them, and nobody
    # else's. The consent and token rows answer for themselves: their read
    # policies show a user only their own.
    policy action([:authorized, :revoke_access]) do
      access_type :strict
      authorize_if actor_present()
    end

    policy action([:authorized, :revoke_access]) do
      authorize_if expr(
                     exists(consents, user_id == ^actor(:id)) or
                       exists(live_refresh_tokens, user_id == ^actor(:id))
                   )
    end
  end

  attributes do
    uuid_v7_primary_key :id

    attribute :client_name, :string do
      constraints max_length: 200
      allow_nil? false
      public? true
    end

    attribute :redirect_uris, {:array, :string} do
      constraints max_length: 10, items: [max_length: 2048]
      allow_nil? false
      public? true
    end

    attribute :grant_types, {:array, :string} do
      constraints max_length: 10, items: [max_length: 100]
      public? true
    end

    attribute :response_types, {:array, :string} do
      constraints max_length: 10, items: [max_length: 100]
      public? true
    end

    attribute :token_endpoint_auth_method, :string do
      constraints max_length: 100
      public? true
    end

    attribute :scope, :string do
      constraints max_length: 1_000
      public? true
    end

    attribute :last_used_at, :utc_datetime_usec do
      public? true
    end

    attribute :cimd_url, :string do
      constraints max_length: 2048
      public? true
    end

    timestamps()
  end

  relationships do
    has_many :consents, Varsel.Accounts.OauthConsent do
      description "The consents users gave this client."
      destination_attribute :client_id
    end

    has_many :live_refresh_tokens, Varsel.Accounts.OauthRefreshToken do
      description "The refresh tokens of this client that still work."
      destination_attribute :client_id
      filter expr(is_nil(rotated_at) and is_nil(revoked_at) and expires_at > now())
    end
  end

  identities do
    identity :by_cimd_url, [:cimd_url]
  end
end
