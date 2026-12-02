# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.CveValidation.Actions.Validate do
  @moduledoc """
  Runs one CVE record validator and wraps its findings in a
  `Varsel.CVE.CveValidation.Result`.

  The `:validator` option names which validator to run, so all five
  validation actions share one implementation. A record over the size limit
  is refused before any validator runs.
  """

  use Ash.Resource.Actions.Implementation

  alias Varsel.CVE.CveValidation.Validators

  @impl Ash.Resource.Actions.Implementation
  def run(input, opts, _context) do
    cve_json = input.arguments.cve_json

    errors =
      with [] <- Validators.size_errors(cve_json) do
        validate(Keyword.fetch!(opts, :validator), cve_json)
      end

    {:ok, Validators.result(errors)}
  end

  defp validate(:all, cve_json), do: Validators.errors(cve_json)
  defp validate(:schema, cve_json), do: Validators.schema_errors(cve_json)
  defp validate(:cvelint, cve_json), do: Validators.cvelint_errors(cve_json)
  defp validate(:hex, cve_json), do: Validators.hex_errors(cve_json)
  defp validate(:eef, cve_json), do: Validators.eef_errors(cve_json)
end
