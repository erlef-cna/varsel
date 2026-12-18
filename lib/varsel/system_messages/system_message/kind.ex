# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.SystemMessages.SystemMessage.Kind do
  @moduledoc """
  How urgent a system message is. The kind sets the colour of the message.
  """

  @behaviour AshGraphql.Type

  use Ash.Type.Enum,
    values: [
      info: "News for visitors, e.g. a new feature.",
      warning: "Something visitors should know about, e.g. planned maintenance.",
      alert: "Something is wrong now, e.g. an outage."
    ]

  @impl AshGraphql.Type
  def graphql_type(_constraints), do: :system_message_kind

  @impl AshGraphql.Type
  def graphql_input_type(_constraints), do: :system_message_kind
end
