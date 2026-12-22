# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Changes.RateLimitReports do
  @moduledoc """
  Rate limits `:submit_report` and `:submit_from_github_advisory` to 25
  submissions per day and reporter for users without a role, both counted
  together. Users the CNA has vouched for (POC or supporter) are not limited.
  """

  use Ash.Resource.Change

  alias Varsel.Accounts.User

  @limit 25
  @per to_timeout(day: 1)

  @impl Ash.Resource.Change
  def change(changeset, _opts, context) do
    case context.actor do
      %User{role: nil, id: user_id} ->
        {module, opts} =
          AshRateLimiter.BuiltinChanges.rate_limit(limit: @limit, per: @per, key: key(user_id))

        module.change(changeset, opts, context)

      _actor ->
        changeset
    end
  end

  @doc """
  Whether `actor` has used up the allowance in the current window. Asking
  counts no hit.
  """
  @spec reached?(User.t() | nil) :: boolean()
  def reached?(%User{role: nil, id: user_id}), do: Varsel.Hammer.get(key(user_id), @per) >= @limit
  def reached?(_actor), do: false

  defp key(user_id), do: "vulnerability_report:submit:user:#{user_id}"
end
