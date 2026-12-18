# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.MaintenanceHTML do
  @moduledoc """
  The page `VarselWeb.Plugs.Maintenance` answers a browser with. It reads
  nothing from the database, so it renders while none is connected.
  """

  use VarselWeb, :html

  alias VarselWeb.Layouts

  attr :title, :string, required: true
  attr :message, :string, required: true

  def page(assigns) do
    ~H"""
    <header class="eef-band border-b border-white/10">
      <div class="container mx-auto px-4 sm:px-6 lg:px-8 max-w-6xl flex items-center gap-3 h-16 text-white">
        <Layouts.eef_logo class="h-7" id="eef-logo-maintenance" />
        <span class="italic font-black text-lg border-l border-white/20 pl-3">CNA</span>
      </div>
    </header>
    <main class="flex-1">
      <.page_header>
        <:eyebrow>HTTP 503</:eyebrow>
        <:title>{@title}</:title>
      </.page_header>
      <.page_container>
        <p id="maintenance-message" class="max-w-2xl text-base-content/70 leading-relaxed">
          {@message}
        </p>
      </.page_container>
    </main>
    <Layouts.site_footer />
    """
  end
end
