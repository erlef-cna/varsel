# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.SystemMessages.SystemMessageTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Fixtures
  alias Varsel.SystemMessages

  setup do
    %{
      poc: Fixtures.register_user("message_poc", :poc),
      supporter: Fixtures.register_user("message_supporter", :supporter),
      user: Fixtures.register_user("message_user")
    }
  end

  defp hours_from_now(hours), do: DateTime.shift(DateTime.utc_now(:second), hour: hours)

  defp message(poc, body, from, until, kind \\ :info) do
    SystemMessages.create_system_message!(
      %{
        body: body,
        kind: kind,
        shown_during: %{lower: hours_from_now(from), upper: hours_from_now(until)}
      },
      actor: poc
    )
  end

  test "everyone reads the messages whose window is open", %{
    poc: poc,
    supporter: supporter,
    user: user
  } do
    open = message(poc, "Maintenance tonight", -1, 1, :warning)
    message(poc, "Coming later", 1, 2)
    message(poc, "Already over", -2, -1)

    for actor <- [nil, user, supporter, poc] do
      assert [%{id: id}] = SystemMessages.list_current_system_messages!(actor: actor)
      assert id == open.id
    end
  end

  test "only a POC lists every message", %{poc: poc, supporter: supporter, user: user} do
    message(poc, "Coming later", 1, 2)
    message(poc, "Already over", -2, -1)

    assert [%{body: "Coming later"}, %{body: "Already over"}] =
             SystemMessages.list_system_messages!(actor: poc)

    for actor <- [nil, user, supporter] do
      assert {:error, %Forbidden{}} = SystemMessages.list_system_messages(actor: actor)
    end
  end

  test "only a POC gets a message by id", %{poc: poc, user: user} do
    open = message(poc, "Now", -1, 1)

    assert {:ok, _message} = SystemMessages.get_system_message(open.id, actor: poc)

    for actor <- [nil, user] do
      assert {:error, %Forbidden{}} = SystemMessages.get_system_message(open.id, actor: actor)
    end
  end

  test "a POC changes and deletes a message", %{poc: poc} do
    message = message(poc, "Maintenance tonight", 1, 2)

    message =
      SystemMessages.update_system_message!(
        message,
        %{body: "Maintenance tomorrow", kind: :alert},
        actor: poc
      )

    assert %{body: "Maintenance tomorrow", kind: :alert} = message
    assert :ok = SystemMessages.destroy_system_message!(message, actor: poc)
  end

  test "nobody else writes messages", %{poc: poc, supporter: supporter, user: user} do
    message = message(poc, "Maintenance tonight", -1, 1)
    window = %{lower: hours_from_now(0), upper: hours_from_now(1)}

    for actor <- [nil, user, supporter] do
      assert {:error, %Forbidden{}} =
               SystemMessages.create_system_message(%{body: "Mine", shown_during: window},
                 actor: actor
               )

      assert {:error, %Forbidden{}} =
               SystemMessages.update_system_message(message, %{body: "Mine"}, actor: actor)

      assert {:error, %Forbidden{}} = SystemMessages.destroy_system_message(message, actor: actor)
    end
  end

  test "a window must end after it starts", %{poc: poc} do
    start = hours_from_now(1)

    for upper <- [start, hours_from_now(0), nil] do
      assert {:error, %Invalid{}} =
               SystemMessages.create_system_message(
                 %{body: "Backwards", shown_during: %{lower: start, upper: upper}},
                 actor: poc
               )
    end
  end
end
