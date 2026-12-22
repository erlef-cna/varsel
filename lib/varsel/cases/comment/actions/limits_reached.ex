# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Comment.Actions.LimitsReached do
  @moduledoc """
  Answers which of the caller's comment rate limits are used up, so a form
  can say so before a post is refused.
  """

  use Ash.Resource.Actions.Implementation

  alias Varsel.Cases.Comment.Changes.RateLimitComments

  @impl Ash.Resource.Actions.Implementation
  def run(_input, _opts, context), do: {:ok, RateLimitComments.reached(context.actor)}
end
