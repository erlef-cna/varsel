# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.SystemMessages do
  @moduledoc """
  System messages: notices a POC writes for every visitor of the site, each
  shown on every page while its time window is open.
  """

  use Ash.Domain,
    otp_app: :varsel,
    extensions: [AshAdmin.Domain, AshGraphql.Domain, AshPaperTrail.Domain]

  alias Varsel.SystemMessages.SystemMessage

  admin do
    show? true
  end

  graphql do
    queries do
      list SystemMessage, :list_current_system_messages, :current
    end
  end

  paper_trail do
    include_versions? true
  end

  resources do
    resource SystemMessage do
      define :list_current_system_messages, action: :current

      define :list_system_messages,
        action: :list,
        default_options: [query: [sort: [shown_during: :desc, id: :asc]]]

      define :get_system_message, action: :list, get_by: [:id]
      define :create_system_message, action: :create
      define :update_system_message, action: :update
      define :destroy_system_message, action: :destroy
    end
  end
end
