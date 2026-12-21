# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Comment.Changes.RateLimitComments do
  @moduledoc """
  Rate limits `:post` for users without a role: 15 comments per 15 minutes,
  and of those 1 with attachments. Users the CNA has vouched for (POC or
  supporter) are not limited.
  """

  use Ash.Resource.Change

  alias AshRateLimiter.BuiltinChanges
  alias Varsel.Accounts.User

  @per to_timeout(minute: 15)

  @impl Ash.Resource.Change
  def change(changeset, _opts, context) do
    case context.actor do
      %User{role: nil, id: user_id} ->
        changeset
        |> limit(15, "case_comment:post:user:#{user_id}", context)
        |> limit_attachments(user_id, context)

      _actor ->
        changeset
    end
  end

  defp limit_attachments(changeset, user_id, context) do
    case Ash.Changeset.get_argument(changeset, :attachments) do
      [_ | _] -> limit(changeset, 1, "case_comment:attachments:user:#{user_id}", context)
      _none -> changeset
    end
  end

  defp limit(changeset, limit, key, context) do
    {module, opts} = BuiltinChanges.rate_limit(limit: limit, per: @per, key: key)
    module.change(changeset, opts, context)
  end
end
