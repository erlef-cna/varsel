# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.Plugs.OauthBearerAuth do
  @moduledoc """
  Authenticates OAuth 2.1 access tokens minted by `Varsel.Oauth2Server`.

  Runs after `VarselWeb.Plugs.ApiKeyAuth`: when that plug already resolved
  an actor, the request passes through. Otherwise `BearerPlug` validates the
  bearer token as an OAuth access token, sets the actor, or replies 401
  with the `WWW-Authenticate` challenge that points OAuth/MCP clients at
  the protected-resource metadata for auto-discovery. A token whose
  refresh-token chain is revoked gets the same 401.

  The required `:scope` option names the scope a token must carry for
  this surface ("mcp" for the MCP endpoint, "gql" for GraphQL); a valid
  token without it gets a 403 `insufficient_scope` response (RFC 6750
  §3.1). An API key is the user's own credential, not a delegated grant, so
  it is exempt from scope checks.
  """
  @behaviour Plug

  import Plug.Conn

  alias AshAuthentication.Phoenix.Oauth2Server.BearerPlug
  alias AshAuthentication.Phoenix.Oauth2Server.Errors
  alias AshAuthentication.Phoenix.Oauth2Server.RequireScopePlug
  alias Varsel.Accounts
  alias Varsel.Accounts.User

  @impl Plug
  def init(opts) do
    %{
      bearer: BearerPlug.init(opts),
      scope: RequireScopePlug.init(opts),
      challenge: %{
        server: Keyword.fetch!(opts, :oauth2_server),
        resource: Keyword.fetch!(opts, :resource),
        scope: Keyword.fetch!(opts, :scope)
      }
    }
  end

  @impl Plug
  def call(conn, %{scope: scope, bearer: bearer, challenge: challenge}) do
    if Ash.PlugHelpers.get_actor(conn) do
      conn
    else
      conn
      |> BearerPlug.call(bearer)
      |> case do
        %Plug.Conn{halted: true} = conn -> conn
        conn -> conn |> refuse_revoked_chain(challenge) |> require_scope(scope)
      end
    end
  end

  @doc """
  Whether the refresh-token chain that the access token with `claims` came
  from is unrevoked. `user` is the token's subject, and a chain of another
  user is not live for them.

  A revocation sets `revoked_at` on every row of a chain, and the expunger
  deletes revoked rows later, so a chain with no unrevoked row is revoked. A
  token without a `chain_id` claim has no chain to check: its client holds no
  refresh token, or the token is older than the claim.
  """
  @spec chain_live?(map(), User.t()) :: boolean()
  def chain_live?(%{"chain_id" => chain_id}, %User{} = user) do
    match?(
      {:ok, [_row | _rows]},
      Accounts.live_oauth_refresh_chain(chain_id, actor: user, query: [limit: 1])
    )
  end

  def chain_live?(_claims, _user), do: true

  defp require_scope(%Plug.Conn{halted: true} = conn, _scope), do: conn
  defp require_scope(conn, scope), do: RequireScopePlug.call(conn, scope)

  # The answer `BearerPlug` gives to a token that does not verify.
  defp refuse_revoked_chain(conn, %{server: server, resource: resource, scope: scope}) do
    if chain_live?(conn.assigns.oauth_claims, Ash.PlugHelpers.get_actor(conn)) do
      conn
    else
      challenge =
        Errors.bearer_challenge([
          {"resource_metadata", Errors.resource_metadata_url(server, Ash.PlugHelpers.get_tenant(conn), resource)},
          {"scope", scope},
          {"error", "invalid_token"}
        ])

      conn
      |> put_resp_header("www-authenticate", challenge)
      |> send_resp(401, "")
      |> halt()
    end
  end
end
