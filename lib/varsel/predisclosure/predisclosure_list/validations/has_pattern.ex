# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.PredisclosureList.Validations.HasPattern do
  @moduledoc """
  At least one purl or repository pattern is set.
  """

  use Ash.Resource.Validation

  @impl Ash.Resource.Validation
  def validate(changeset, _opts, _context) do
    if Enum.empty?(Ash.Changeset.get_attribute(changeset, :purl_patterns) || []) and
         Enum.empty?(Ash.Changeset.get_attribute(changeset, :repo_url_patterns) || []) do
      {:error, field: :purl_patterns, message: "needs at least one purl or repository pattern"}
    else
      :ok
    end
  end
end
