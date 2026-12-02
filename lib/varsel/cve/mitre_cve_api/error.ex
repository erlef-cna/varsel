# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.MitreCveApi.Error do
  @moduledoc """
  MITRE refused a request of `Varsel.CVE.MitreCveApi`, or the request did not
  reach MITRE. The streams of that module raise it, and the actions that
  consume them return it.
  """

  use Splode.Error, fields: [:operation, :reason], class: :unknown

  @impl Exception
  def message(%{operation: operation, reason: reason}), do: "#{operation} failed: #{reason}"
end
