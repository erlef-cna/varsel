# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.GraphqlSocketLogTest do
  use Varsel.DataCase, async: false

  import ExUnit.CaptureLog
  import Phoenix.ChannelTest, only: [connect: 2]
  import Varsel.Fixtures

  alias VarselWeb.GraphqlSocket

  @endpoint VarselWeb.Endpoint

  # Phoenix logs a connect at :info, which the test config drops.
  setup do
    Logger.put_module_level(Phoenix.Logger, :info)
    on_exit(fn -> Logger.delete_module_level(Phoenix.Logger) end)
  end

  test "the connect log leaves out the API key of an accepted connect" do
    user = register_user("socket_log_alice", :poc)
    {_api_key, plaintext} = create_api_key(user)

    log =
      capture_log(fn ->
        assert {:ok, _socket} = connect(GraphqlSocket, %{"api_key" => plaintext})
      end)

    assert log =~ "CONNECTED TO VarselWeb.GraphqlSocket"
    refute log =~ plaintext
  end

  test "the connect log leaves out the API key of a refused connect" do
    log =
      capture_log(fn ->
        assert :error = connect(GraphqlSocket, %{"api_key" => "eefcna_nonsense"})
      end)

    assert log =~ "REFUSED CONNECTION TO VarselWeb.GraphqlSocket"
    refute log =~ "eefcna_nonsense"
  end

  test "the connect log leaves out the OAuth token" do
    log =
      capture_log(fn ->
        assert :error = connect(GraphqlSocket, %{"token" => "not-a-token"})
      end)

    assert log =~ "REFUSED CONNECTION TO VarselWeb.GraphqlSocket"
    refute log =~ "not-a-token"
  end
end
