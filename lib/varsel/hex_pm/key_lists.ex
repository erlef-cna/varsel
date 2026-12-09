# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.HexPm.KeyLists do
  @moduledoc """
  Holds the key lists that verify a hex registry signed with root keys.

  hex_core checks each registry resource against these lists, and checks
  each newly fetched list against the stored one so that a repository cannot
  roll back to older keys. The lists are kept per repository URL and fetched
  again when they are a day old, as the hex_core changelog for 0.22.0
  requires.
  """

  use GenServer

  require Logger

  @max_age to_timeout(day: 1)

  @doc false
  def start_link(opts), do: GenServer.start_link(__MODULE__, :ok, Keyword.put_new(opts, :name, __MODULE__))

  @doc """
  Returns the key lists for the repository of `config`, fetched when none are
  stored or the stored ones are a day old.

  A failed fetch keeps lists that are stored already. hex_core still checks
  their own expiry on every request.
  """
  @spec fetch(map()) :: {:ok, map()} | {:error, term()}
  def fetch(config), do: GenServer.call(__MODULE__, {:fetch, config}, :infinity)

  @doc """
  Fetches the key lists again after `stale` failed to verify a resource.

  When another caller replaced `stale` already, returns the lists it stored.
  """
  @spec refresh(map(), map()) :: {:ok, map()} | {:error, term()}
  def refresh(config, stale), do: GenServer.call(__MODULE__, {:refresh, config, stale}, :infinity)

  @impl GenServer
  def init(:ok), do: {:ok, %{}}

  @impl GenServer
  def handle_call({:fetch, %{repo_url: url} = config}, _from, state) do
    case Map.fetch(state, url) do
      {:ok, %{lists: lists, fetched_at: fetched_at}} ->
        if System.monotonic_time(:millisecond) - fetched_at < @max_age do
          {:reply, {:ok, lists}, state}
        else
          update(config, lists, state, fallback?: true)
        end

      :error ->
        update(config, :undefined, state, fallback?: false)
    end
  end

  def handle_call({:refresh, %{repo_url: url} = config, stale}, _from, state) do
    case Map.fetch(state, url) do
      {:ok, %{lists: ^stale}} -> update(config, stale, state, fallback?: false)
      {:ok, %{lists: lists}} -> {:reply, {:ok, lists}, state}
      :error -> update(config, :undefined, state, fallback?: false)
    end
  end

  defp update(%{repo_url: url} = config, stored, state, fallback?: fallback?) do
    case :hex_repo.update_key_lists(Map.put(config, :repo_key_lists, stored)) do
      {:ok, lists, info} ->
        warn_retiring(url, info)
        entry = %{lists: lists, fetched_at: System.monotonic_time(:millisecond)}
        {:reply, {:ok, lists}, Map.put(state, url, entry)}

      {:error, reason} when fallback? ->
        Logger.warning("Kept stored hex registry key lists for #{url}: #{inspect(reason)}")
        {:reply, {:ok, stored}, state}

      {:error, reason} ->
        {:reply, {:error, reason}, state}
    end
  end

  defp warn_retiring(url, %{root_keys_retiring: true, retires_at: retires_at}) do
    Logger.warning(
      "The hex registry at #{url} marks no configured root key active " <>
        "(retires at #{inspect(retires_at)}). Update the root keys."
    )
  end

  defp warn_retiring(_url, _info), do: :ok
end
