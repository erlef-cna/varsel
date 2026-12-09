# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.HexPm do
  @moduledoc """
  Thin client for hex.pm.

  Talks to the same instance sign-in does: hex.pm is self-hostable, and asking
  one host who a user is while asking another whether that user exists would
  answer about two different people. Users are looked up on that instance's
  API; packages are read from its signed registry, which is unauthenticated
  and not rate limited. The registry host and its keys follow the instance:
  hex.pm's root keys are hex_core's defaults, staging's root keys and a local
  hexpm checkout's RSA key are known here, and any other instance is expected
  at `<base_url>/repo` with its keys supplied through the `:hex_core` config.

  Extra `hex_core` configuration (a stub HTTP adapter in tests) is merged in
  via `config :varsel, :hex_core, %{http_adapter: {MyAdapter, %{}}}`. The
  contact lookup goes through `Req` instead, since hex.pm serves it as plain
  JSON behind a service token. Its request options (a `Req.Test` plug in
  tests) come from `config :varsel, :hex_api`.
  """

  alias Varsel.HexPm.KeyLists
  alias Varsel.HexPm.ServiceToken

  @typedoc """
  Who a hex.pm account belongs to. `email` is `nil` when the account has no
  verified address.
  """
  @type contact :: %{username: String.t(), name: String.t(), email: String.t() | nil}

  # registry/staging/root-keys/ in hexpm/hexpm-ops.
  @staging_repo_root_keys [
    """
    -----BEGIN PUBLIC KEY-----
    MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAES5MCUHaCoFsIyMWNB0cUi7LdveZZRKQL
    wkG33aI30gl1FkeDzTRkFobunKKGJLiSf/w56jR/eBxwLDLE7GsOyFVq2cQDD6L2
    L/nGB3uPwQyL8HcQk446MDgul6tlq+Jp
    -----END PUBLIC KEY-----
    """,
    """
    -----BEGIN PUBLIC KEY-----
    MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEN0abHqkAl2ovmmPfsVVKM5OlYzUQBxO5
    KM2SsrWfxM4F5ryFsnURcS7bLw0xbb+tCgGmBi3kXtkrz46H+kvNZeLkezxx5e8X
    bgYe7Uf4ti9CQtHsy505xVL/rEjIvBq0
    -----END PUBLIC KEY-----
    """,
    """
    -----BEGIN PUBLIC KEY-----
    MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAErhhgiJZJWe4VCgIWTwBjrYlReCtf0Xi+
    +CP1vWvi8iuQ6vbSPosJ7RVmq53sCbAtOV4QrgIyi1ufWHIj1sPz+eWV+oP60Ut5
    0YqUU+gTXRnGqZKU6BPTKjso4KV2sOgp
    -----END PUBLIC KEY-----
    """
  ]

  # hexpm's dev signing key (test/fixtures/private.pem in its repository).
  @dev_repo_public_key """
  -----BEGIN PUBLIC KEY-----
  MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA70iFalPXSDJX0ZqQNYw2
  yPyMWmpV4ssLwuGm4l3TjS50UgKYnyL2j7m0mmO7DhLNqRKn8IsIJoHeeuFhf5cv
  W162mp2Kn2e9LXRobafYIM3hxzB8LZqeQjxPR6xsDkY5HgQsxtTkbNRq/8ODAjx6
  XsZgFRSkjgD+nWO0D4i67+8lWSyGBaXAvyYQVRimkvm400PYD4RT2dk9lSrBjhAv
  sZ+buCX/F8XuK2sOdhoFC7PXz4kO2q41IF1LjVfKz6WdXH91jUCUG80TAzK35lRT
  GRes/NOIV/aYwt6fc3BjgzOg/X8ucFwuWi5Tn5lU+eFYHcv1Qyxxx9yi03pZ7hH4
  iwIDAQAB
  -----END PUBLIC KEY-----
  """

  @doc """
  Checks whether a package exists on hex.pm.

  Returns `{:ok, true | false}` or `{:error, reason}` on transport errors.
  """
  @spec package_exists?(String.t()) :: {:ok, boolean()} | {:error, String.t()}
  def package_exists?(name) when is_binary(name) do
    case get_package(name) do
      {:ok, {200, _headers, _package}} -> {:ok, true}
      {:ok, {404, _headers, _body}} -> {:ok, false}
      {:ok, {status, _headers, _body}} -> {:error, "hex.pm returned #{status} for #{name}"}
      {:error, reason} -> {:error, "hex.pm request for #{name} failed: #{inspect(reason)}"}
    end
  end

  @doc """
  Lists all released versions of a package on hex.pm.

  Returns `{:ok, versions}` or `{:error, reason}` when the package does not
  exist or the request fails.
  """
  @spec package_versions(String.t()) :: {:ok, [String.t()]} | {:error, String.t()}
  def package_versions(name) when is_binary(name) do
    case get_package(name) do
      {:ok, {200, _headers, %{releases: releases}}} ->
        {:ok, Enum.map(releases, & &1.version)}

      {:ok, {status, _headers, _body}} ->
        {:error, "hex.pm returned #{status} for #{name}"}

      {:error, reason} ->
        {:error, "hex.pm request for #{name} failed: #{inspect(reason)}"}
    end
  end

  @typedoc """
  A hex.pm account as its public profile shows it: the username as hex.pm
  spells it, the full name, and the email address the account made public,
  the last two `nil` when it shows none.
  """
  @type user :: %{username: String.t(), name: String.t() | nil, email: String.t() | nil}

  @doc "Whether a hex.pm account with this username exists, with its canonical spelling, name and public address."
  @spec user(String.t()) :: {:ok, user()} | :not_found
  def user(username) when is_binary(username) do
    case :hex_api_user.get(config(), username) do
      {:ok, {200, _headers, %{"username" => canonical} = body}} ->
        {:ok, %{username: canonical, name: blank_to_nil(body["full_name"]), email: body["email"]}}

      {:ok, {404, _headers, _body}} ->
        :not_found
    end
  end

  @doc """
  Asks hex.pm who an account belongs to.

  `name` is a username or an email address. hex.pm answers about a person's
  own account only. An organization, service or deactivated account is
  `:not_found`, and so is a name it does not know.
  """
  @spec contact(String.t()) :: {:ok, contact()} | :not_found | {:error, term()}
  def contact(name) when is_binary(name) do
    audience = base_url()
    path = "/api/users/#{URI.encode(name, &URI.char_unreserved?/1)}/contact"

    with {:ok, token} <- ServiceToken.sign(audience),
         {:ok, response} <- Req.get(contact_req(audience), url: path, auth: {:bearer, token}) do
      case response do
        %Req.Response{status: 200, body: %{"username" => username, "name" => display_name} = body} ->
          {:ok, %{username: username, name: display_name, email: body["email"]}}

        %Req.Response{status: 404} ->
          :not_found

        %Req.Response{} = response ->
          {:error, response}
      end
    end
  end

  defp blank_to_nil(name) when is_binary(name) do
    case String.trim(name) do
      "" -> nil
      trimmed -> trimmed
    end
  end

  defp blank_to_nil(_name), do: nil

  defp contact_req(base_url) do
    Req.new(
      [base_url: base_url, retry: false, headers: [{"accept", "application/json"}]] ++
        Application.get_env(:varsel, :hex_api, [])
    )
  end

  # httpc waits without limit unless it is told a timeout.
  @http_adapter {:hex_http_httpc,
                 %{
                   profile: :default,
                   http_options: [
                     timeout: to_timeout(second: 5),
                     connect_timeout: to_timeout(second: 5)
                   ]
                 }}

  defp get_package(name) do
    config = config()

    case config do
      %{repo_verify: true, repo_root_keys: root_keys} when is_list(root_keys) ->
        with {:ok, lists} <- KeyLists.fetch(config) do
          get_package(config, lists, name)
        end

      _config ->
        :hex_repo.get_package(config, name)
    end
  end

  defp get_package(config, lists, name) do
    case :hex_repo.get_package(Map.put(config, :repo_key_lists, lists), name) do
      {:error, reason} when reason in [:untrusted_signature, :untrusted_freshness] ->
        with {:ok, fresh} <- KeyLists.refresh(config, lists) do
          :hex_repo.get_package(Map.put(config, :repo_key_lists, fresh), name)
        end

      result ->
        result
    end
  end

  defp config do
    :hex_core.default_config()
    |> Map.put(:http_adapter, @http_adapter)
    |> Map.merge(instance_config())
    |> Map.merge(Application.get_env(:varsel, :hex_core, %{}))
  end

  # The OAuth strategy's `base_url` is the site root and it appends `/api`,
  # which is also how hex.pm's own default is shaped.
  defp instance_config do
    base_url = base_url()
    Map.put(repo_config(base_url), :api_url, base_url <> "/api")
  end

  defp base_url do
    :varsel
    |> Application.get_env(:hex, [])
    |> Keyword.get(:base_url, "https://hex.pm")
    |> String.trim_trailing("/")
  end

  defp repo_config("https://hex.pm"), do: %{}

  defp repo_config("https://staging.hex.pm"),
    do: %{
      repo_url: "https://repo.staging.hex.pm",
      repo_root_keys: @staging_repo_root_keys,
      repo_root_threshold: 2,
      repo_min_key_list_version: 3
    }

  defp repo_config("http://localhost:" <> _port = base_url),
    do: %{repo_url: base_url <> "/repo", repo_public_key: @dev_repo_public_key, repo_root_keys: :undefined}

  defp repo_config(base_url), do: %{repo_url: base_url <> "/repo"}
end
