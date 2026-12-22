# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Case.Actions.ReportLimitReached do
  @moduledoc """
  Answers whether the caller's report rate limit is used up, so the report
  page can say so before a submission is refused.
  """

  use Ash.Resource.Actions.Implementation

  alias Varsel.Cases.Case.Changes.RateLimitReports

  @impl Ash.Resource.Actions.Implementation
  def run(_input, _opts, context), do: {:ok, RateLimitReports.reached?(context.actor)}
end
