# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.GitHub.ClientTest do
  use ExUnit.Case, async: true

  alias Varsel.GitHub.Client

  defp get_repository(owner, repo) do
    Req.get(Client.api(), url: "/repos/:owner/:repo", path_params: [owner: owner, repo: repo])
  end

  test "a dot segment or a foreign character in a path parameter stops the request" do
    Req.Test.stub(Client, fn _conn -> flunk("GitHub was contacted") end)

    for {owner, repo} <- [
          {"acme", ".."},
          {"acme", "."},
          {"..", "acme_lib"},
          {".", "acme_lib"},
          {"acme", "lib/../../user"},
          {"acme", "lib?x=1"},
          {"acme", ""}
        ] do
      assert {:error, %ArgumentError{}} = get_repository(owner, repo)
    end
  end

  test "a name with dots in it is sent" do
    Req.Test.stub(Client, fn conn ->
      Req.Test.json(conn, %{"path" => conn.request_path})
    end)

    assert {:ok, %{status: 200, body: %{"path" => "/repos/acme/my.repo"}}} =
             get_repository("acme", "my.repo")
  end
end
