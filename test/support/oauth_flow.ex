# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Test.OauthFlow do
  @moduledoc """
  Runs the OAuth 2.1 server's own steps for a test: client registration,
  consent, authorization code and token exchange.
  """

  alias AshAuthentication.Oauth2Server.Authorize
  alias AshAuthentication.Oauth2Server.Register
  alias AshAuthentication.Oauth2Server.Token
  alias Varsel.Accounts.OauthClient
  alias Varsel.Oauth2Server

  @doc "Registers a client with the given name and redirect URI."
  @spec register_client(String.t(), String.t()) :: OauthClient.t()
  def register_client(name, redirect_uri) do
    {:ok, client, _metadata} =
      Register.register(Oauth2Server, %{
        "client_name" => name,
        "redirect_uris" => [redirect_uri],
        "grant_types" => ["authorization_code", "refresh_token"]
      })

    client
  end

  @doc """
  The user consents to `client` for `surface` (`:mcp` or `:gql`) and the
  client exchanges the code. Returns the token response, refresh token
  included.
  """
  @spec authorize(Varsel.Accounts.User.t(), OauthClient.t(), :mcp | :gql) :: map()
  def authorize(user, client, surface) do
    scope = to_string(surface)
    resource = Oauth2Server.resource_url(surface)
    [redirect_uri | _rest] = client.redirect_uris
    verifier = Base.url_encode64(:crypto.strong_rand_bytes(32), padding: false)

    {:ok, validated} =
      Authorize.validate_request(Oauth2Server, %{
        "client_id" => client.id,
        "redirect_uri" => redirect_uri,
        "response_type" => "code",
        "code_challenge" => Base.url_encode64(:crypto.hash(:sha256, verifier), padding: false),
        "code_challenge_method" => "S256",
        "scope" => scope,
        "resource" => resource
      })

    Authorize.grant_consent!(Oauth2Server, user, client, scope)
    code = Authorize.issue_code!(Oauth2Server, user, validated)

    {:ok, tokens} =
      Token.exchange_authorization_code(Oauth2Server, %{
        "grant_type" => "authorization_code",
        "code" => code.id,
        "code_verifier" => verifier,
        "client_id" => client.id,
        "redirect_uri" => redirect_uri,
        "resource" => resource
      })

    tokens
  end

  @doc "The client presents `refresh_token`, as it does at the token endpoint."
  @spec refresh(OauthClient.t(), String.t()) :: {:ok, map()} | {:error, atom()}
  def refresh(client, refresh_token) do
    Token.exchange_refresh_token(Oauth2Server, %{
      "grant_type" => "refresh_token",
      "refresh_token" => refresh_token,
      "client_id" => client.id
    })
  end
end
