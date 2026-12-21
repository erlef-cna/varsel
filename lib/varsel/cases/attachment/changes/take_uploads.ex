# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Attachment.Changes.TakeUploads do
  @moduledoc """
  Fills the private `:attachment_inputs` argument with the `:attach` input of
  each file in `:attachments`, for the action's `manage_relationship` to
  store.
  """

  use Ash.Resource.Change

  alias Ash.Changeset
  alias Varsel.Cases.Attachment.Upload

  @impl Ash.Resource.Change
  def change(changeset, _opts, _context) do
    inputs =
      changeset
      |> Changeset.get_argument(:attachments)
      |> List.wrap()
      |> Enum.map(&Upload.attach_input/1)

    Changeset.set_argument(changeset, :attachment_inputs, inputs)
  end
end
