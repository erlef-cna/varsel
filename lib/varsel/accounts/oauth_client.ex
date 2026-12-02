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

  identities do
    identity :by_cimd_url, [:cimd_url]
  end
end
