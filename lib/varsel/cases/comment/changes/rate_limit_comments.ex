# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Comment.Changes.RateLimitComments do
  @moduledoc """
  Rate limits `:post` for users without a role: 15 comments per 15 minutes,
  and 10 comments with attachments per hour. Users the CNA has vouched for
  (POC or supporter) are not limited.
  """

  use Ash.Resource.Change

  alias AshRateLimiter.BuiltinChanges
  alias Varsel.Accounts.User

  @comments %{limit: 15, per: to_timeout(minute: 15)}
  @attachments %{limit: 10, per: to_timeout(hour: 1)}

  @impl Ash.Resource.Change
  def change(changeset, _opts, context) do
    case context.actor do
      %User{role: nil, id: user_id} ->
        changeset
        |> limit(@comments, comments_key(user_id), context)
        |> limit_attachments(user_id, context)

      _actor ->
        changeset
    end
  end

  @doc """
  Which limits of `actor` are used up in the current window. Asking counts
  no hit.
  """
  @spec reached(User.t() | nil) :: %{comments: boolean(), attachments: boolean()}
  def reached(%User{role: nil, id: user_id}) do
    %{
      comments: reached?(@comments, comments_key(user_id)),
      attachments: reached?(@attachments, attachments_key(user_id))
    }
  end

  def reached(_actor), do: %{comments: false, attachments: false}

  defp reached?(%{limit: limit, per: per}, key), do: Varsel.Hammer.get(key, per) >= limit

  defp comments_key(user_id), do: "case_comment:post:user:#{user_id}"
  defp attachments_key(user_id), do: "case_comment:attachments:user:#{user_id}"

  defp limit_attachments(changeset, user_id, context) do
    case Ash.Changeset.get_argument(changeset, :attachments) do
      [_ | _] -> limit(changeset, @attachments, attachments_key(user_id), context)
      _none -> changeset
    end
  end

  defp limit(changeset, %{limit: limit, per: per}, key, context) do
    {module, opts} = BuiltinChanges.rate_limit(limit: limit, per: per, key: key)
    module.change(changeset, opts, context)
  end
end
