# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrail do
  @moduledoc """
  The paper-trail versions of every resource, as one thing to maintain.
  """

  use Ash.Domain, otp_app: :varsel

  resources do
    resource Varsel.AuditTrail.Retention do
      define :purge_audit_trail, action: :purge
    end
  end
end
