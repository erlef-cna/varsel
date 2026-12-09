# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.HexPmSignedRegistryTest do
  use ExUnit.Case, async: false

  alias Varsel.HexPm

  defmodule Registry do
    @moduledoc false
    @behaviour :hex_http

    @impl :hex_http
    def request(:get, url, _headers, _body, %{files: files, test: test}) do
      path = url |> to_string() |> URI.parse() |> Map.fetch!(:path)
      send(test, {:requested, path})

      case Agent.get(files, &Map.fetch(&1, path)) do
        {:ok, body} -> {:ok, {200, %{}, body}}
        :error -> {:ok, {404, %{}, ""}}
      end
    end

    @impl :hex_http
    def request_to_file(_method, _url, _headers, _body, _filename, _adapter_config) do
      {:error, :not_supported}
    end
  end

  setup do
    root = key()
    intermediate = key()
    files = start_supervised!({Agent, fn -> %{} end})
    prefix = "/repo-#{System.unique_integer([:positive])}"

    original = Application.get_env(:varsel, :hex_core)

    Application.put_env(:varsel, :hex_core, %{
      http_adapter: {Registry, %{files: files, test: self()}},
      repo_url: "https://registry.test" <> prefix,
      repo_root_keys: [pem(root)],
      repo_root_threshold: 1,
      repo_min_key_list_version: 0
    })

    on_exit(fn -> Application.put_env(:varsel, :hex_core, original) end)

    serve = fn path, body -> Agent.update(files, &Map.put(&1, prefix <> path, body)) end

    serve.(
      "/keys/intermediate",
      :hex_registry.build_intermediate_keys(
        %{
          version: 1,
          expires_at: in_days(30),
          root_keys: [entry(root)],
          intermediate_keys: [entry(intermediate)]
        },
        [root]
      )
    )

    %{intermediate: intermediate, serve: serve, prefix: prefix}
  end

  test "verifies a package against the key lists", %{intermediate: intermediate, serve: serve} do
    signing = key()
    serve.("/keys/signing", signing_keys(1, signing, intermediate))
    serve.("/packages/plug", package("plug", ["1.0.0", "1.1.0"], signing))

    assert HexPm.package_versions("plug") == {:ok, ["1.0.0", "1.1.0"]}
  end

  test "fetches the key lists again when the signing key changed",
       %{intermediate: intermediate, serve: serve, prefix: prefix} do
    old = key()
    serve.("/keys/signing", signing_keys(1, old, intermediate))
    serve.("/packages/plug", package("plug", ["1.0.0"], old))
    assert HexPm.package_versions("plug") == {:ok, ["1.0.0"]}

    new = key()
    serve.("/keys/signing", signing_keys(2, new, intermediate))
    serve.("/packages/plug", package("plug", ["1.0.0", "2.0.0"], new))

    signing_path = prefix <> "/keys/signing"
    assert_received {:requested, ^signing_path}

    assert HexPm.package_versions("plug") == {:ok, ["1.0.0", "2.0.0"]}
    assert_received {:requested, ^signing_path}
  end

  test "refuses a package no listed signing key signed", %{
    intermediate: intermediate,
    serve: serve
  } do
    serve.("/keys/signing", signing_keys(1, key(), intermediate))
    serve.("/packages/plug", package("plug", ["1.0.0"], key()))

    assert HexPm.package_versions("plug") ==
             {:error, "hex.pm request for plug failed: :untrusted_signature"}
  end

  defp key, do: :public_key.generate_key({:namedCurve, :secp256r1})

  defp entry(key) do
    %{
      algorithm: :KEY_ALGORITHM_ECDSA_P256_SHA256,
      public_key: :hex_registry.public_key_der(key),
      status: :KEY_ACTIVE
    }
  end

  defp pem(key) do
    :public_key.pem_encode([
      {:SubjectPublicKeyInfo, :hex_registry.public_key_der(key), :not_encrypted}
    ])
  end

  defp signing_keys(version, signing, intermediate) do
    :hex_registry.build_signing_keys(
      %{version: version, expires_at: in_days(30), signing_keys: [entry(signing)]},
      [intermediate]
    )
  end

  defp package(name, versions, signing) do
    releases = Enum.map(versions, &%{version: &1, inner_checksum: <<>>, dependencies: []})

    :hex_registry.build_package(%{repository: "hexpm", name: name, releases: releases}, :none, [
      signing
    ])
  end

  defp in_days(days), do: System.os_time(:second) + days * 86_400
end
