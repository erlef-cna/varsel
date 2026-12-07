# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.OtpVersionsTable do
  @moduledoc """
  Queries erlang/otp's `otp_versions.table`, which maps every OTP release
  (e.g. OTP-27.3.4.1) to the exact application versions shipped in it
  (ssh-5.2.3.4, stdlib-6.2.2.1, ...). Needed to resolve `pkg:otp/<app>`
  channel boundaries from OTP release tags.

  The table covers OTP-17.0 and later, which is every release
  `Varsel.Cases.Reachability.OTPVersion` treats as a version. It is fetched
  from the erlang/otp default branch through the GitHub contents API, with
  the home organization's installation token
  (`Varsel.GitHub.Credentials.public_read_or_anonymous/0`), and cached in
  `:persistent_term` for an hour.
  """

  alias Varsel.Cases.Reachability.OTPVersion
  alias Varsel.GitHub.Client
  alias Varsel.GitHub.Credentials

  @cache_key {__MODULE__, :table}
  @cache_ttl_seconds 3600

  @doc "The version of `app` shipped in the given OTP release tag (e.g. \"OTP-27.3.4.1\")."
  @spec app_version(String.t(), String.t()) :: {:ok, String.t()} | :error
  def app_version(release, app) do
    release = normalize_release(release)

    with {:ok, apps} <- Map.fetch(rows(), release) do
      Map.fetch(apps, app)
    end
  end

  @doc "Every OTP release in the table, newest first."
  @spec releases() :: [String.t()]
  def releases do
    rows() |> Map.keys() |> Enum.sort({:desc, OTPVersion})
  end

  @doc """
  The version `app` had when the vulnerability was introduced: its version in
  the introducing release if it shipped there, else its version in the first
  release at-or-after that ships it (apps extracted from other apps, e.g.
  tftp split out of inets). `:error` when `intro_release` is not an OTP release.
  """
  @spec first_shipped_version(String.t(), String.t()) :: {:ok, String.t()} | :error
  def first_shipped_version(intro_release, app) do
    intro_release = normalize_release(intro_release)

    case app_version(intro_release, app) do
      {:ok, version} -> {:ok, version}
      :error -> first_shipped_after(intro_release, app, OTPVersion.release?(intro_release))
    end
  end

  defp first_shipped_after(_intro_release, _app, false), do: :error

  defp first_shipped_after(intro_release, app, true) do
    releases()
    |> Enum.reverse()
    |> Enum.filter(&(OTPVersion.compare(&1, intro_release) != :lt))
    |> Enum.find_value(:error, &ok_app_version(&1, app))
  end

  defp ok_app_version(release, app) do
    case app_version(release, app) do
      {:ok, version} -> {:ok, version}
      :error -> nil
    end
  end

  @doc "Drops the cached table (next query refetches). Used by tests."
  @spec reset() :: :ok
  def reset do
    :persistent_term.erase(@cache_key)
    :ok
  end

  # Releases are keyed `OTP-<numeric>`; accept the bare form (27.0) too.
  defp normalize_release("OTP-" <> _ = release), do: release
  defp normalize_release(release), do: "OTP-" <> release

  defp rows do
    now = System.monotonic_time(:second)

    case :persistent_term.get(@cache_key, nil) do
      {fetched_at, rows} when now - fetched_at < @cache_ttl_seconds ->
        rows

      _stale ->
        rows = fetch_and_parse()
        :persistent_term.put(@cache_key, {now, rows})
        rows
    end
  end

  defp fetch_and_parse do
    {:ok, token} = Credentials.public_read_or_anonymous()

    %{status: 200, body: body} =
      (token && [auth: {:bearer, token}])
      |> List.wrap()
      |> Client.api()
      |> Req.merge(retry: :transient, headers: [accept: "application/vnd.github.raw"])
      |> Req.merge(Application.get_env(:varsel, :otp_versions_table, []))
      |> Req.get!(url: "/repos/erlang/otp/contents/otp_versions.table")

    body
    |> String.split("\n", trim: true)
    |> Map.new(&parse_row/1)
  end

  # A row looks like: OTP-28.3.2 : crypto-5.8.1 erts-16.2.1 # asn1-5.4.2 ... :
  # Both sides of the `#` ship in the release; `#` only separates "updated
  # here" from "carried over".
  defp parse_row(line) do
    [release | rest] = String.split(line, ~r/\s+/, trim: true)

    apps =
      rest
      |> Enum.reject(&(&1 in [":", "#"]))
      |> Map.new(&split_app/1)

    {release, apps}
  end

  # "common_test-1.27.7" -> {"common_test", "1.27.7"} (right-most "-" separates).
  defp split_app(token) do
    [version | name_parts] = token |> String.split("-") |> Enum.reverse()
    {name_parts |> Enum.reverse() |> Enum.join("-"), version}
  end
end
