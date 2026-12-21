# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.Validations.TotalSize do
  @moduledoc """
  The files in the `:attachments` argument together hold at most
  `Varsel.Cases.Attachment.max_total_size/0` bytes.
  """

  use Ash.Resource.Validation

  alias Varsel.Cases.Attachment

  @impl Ash.Resource.Validation
  def validate(changeset, _opts, _context) do
    total =
      changeset
      |> Ash.Changeset.get_argument(:attachments)
      |> List.wrap()
      |> Enum.reduce(0, &(byte_size(&1.data) + &2))

    max = Attachment.max_total_size()

    if total > max,
      do:
        {:error,
         field: :attachments, message: "The files together are larger than %{max} MiB.", vars: [max: div(max, 1_048_576)]},
      else: :ok
  end
end
