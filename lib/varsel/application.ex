# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Application do
  # See https://hexdocs.pm/elixir/Application.html
  # for more information on OTP Applications
  @moduledoc false

  use Application

  alias Varsel.Markdown.CodeBlock

  @impl Application
  def start(_type, _args) do
    Lumis.Languages.async_load(CodeBlock.languages())

    mode = Varsel.Maintenance.mode()

    # Offline maintenance starts nothing that opens a database connection.
    database = &if(mode == :offline, do: [], else: [&1])

    children =
      List.flatten([
        database.({AshAuthentication.Oauth2Server.Supervisor, [otp_app: :varsel]}),
        VarselWeb.Telemetry,
        Varsel.Vault,
        database.(Varsel.Repo),
        {DNSCluster, query: Application.get_env(:varsel, :dns_cluster_query) || :ignore},
        database.({Oban, oban_config(mode)}),
        {Phoenix.PubSub, name: Varsel.PubSub},
        {Varsel.Hammer, clean_period: to_timeout(minute: 10)},
        Varsel.HexPm.KeyLists,
        Varsel.Cases.Derivation.GitRepo.Supervisor,
        # Start to serve requests, typically the last entry
        VarselWeb.Endpoint,
        database.({AshAuthentication.Supervisor, [otp_app: :varsel]}),
        {Absinthe.Subscription, VarselWeb.Endpoint},
        AshGraphql.Subscription.Batcher
      ])

    # See https://hexdocs.pm/elixir/Supervisor.html
    # for other strategies and supported options
    opts = [strategy: :one_for_one, name: Varsel.Supervisor]
    Supervisor.start_link(children, opts)
  end

  # Online maintenance runs no jobs and schedules none. Jobs that come due in
  # the meantime run once it ends.
  defp oban_config(mode) do
    config =
      AshOban.config(
        Application.fetch_env!(:varsel, :ash_domains),
        Application.fetch_env!(:varsel, Oban)
      )

    if mode == :online, do: Keyword.merge(config, queues: false, plugins: false), else: config
  end

  # Tell Phoenix to update the endpoint configuration
  # whenever the application is updated.
  @impl Application
  def config_change(changed, _new, removed) do
    VarselWeb.Endpoint.config_change(changed, removed)
    :ok
  end
end
