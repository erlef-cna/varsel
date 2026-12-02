# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.OauthClient.Changes.RevokeAccess do
  @moduledoc """
  Behind `Varsel.Accounts.OauthClient`'s `:revoke_access`. Withdraws what the
  client holds for the acting user, in the action's transaction.
  """

  use Ash.Resource.Change

  alias Varsel.Accounts
  alias Varsel.Accounts.OauthAuthorizationCode
  alias Varsel.Accounts.OauthConsent
  alias Varsel.Accounts.OauthRefreshToken

  require Ash.Query

  @impl Ash.Resource.Change
  def change(changeset, _opts, context) do
    Ash.Changeset.after_action(changeset, fn _changeset, client ->
      withdraw(client, context)
      {:ok, client}
    end)
  end

  defp withdraw(client, %{actor: %{id: user_id}} = context) do
    opts =
      Ash.Context.to_opts(context,
        bulk_options: [
          strategy: [:atomic, :atomic_batches, :stream],
          return_errors?: true,
          stop_on_error?: true
        ]
      )

    # The library reads a chain as revoked only when every row of it is, the
    # rotated ones included.
    # Bulk actions notify only when asked, and the notification needs the
    # rows: without both, the open sockets of the chains are never told to
    # disconnect.
    OauthRefreshToken
    |> Ash.Query.filter(client_id == ^client.id and user_id == ^user_id and is_nil(revoked_at))
    |> Accounts.revoke_oauth_refresh_token!(
      %{},
      Keyword.update!(
        opts,
        :bulk_options,
        &Keyword.merge(&1, notify?: true, return_records?: true)
      )
    )

    OauthConsent
    |> Ash.Query.filter(client_id == ^client.id and user_id == ^user_id)
    |> Accounts.withdraw_oauth_consent!(%{}, opts)

    OauthAuthorizationCode
    |> Ash.Query.filter(client_id == ^client.id and user_id == ^user_id and is_nil(consumed_at))
    |> Accounts.delete_oauth_authorization_code!(%{}, opts)
  end
end
