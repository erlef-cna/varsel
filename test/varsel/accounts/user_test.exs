# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.UserTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Accounts
  alias Varsel.Accounts.User
  alias Varsel.Notifications.Preference

  defp register_user(handle \\ nil) do
    handle = handle || "user#{System.unique_integer([:positive])}"
    sub = System.unique_integer([:positive])

    Ash.create!(
      User,
      %{
        user_info: %{
          "sub" => sub,
          "preferred_username" => handle,
          "name" => "Test User",
          "email" => Varsel.Fixtures.email(handle, sub)
        },
        oauth_tokens: %{"access_token" => "gho_secret_token"}
      },
      action: :register_with_github,
      authorize?: false
    )
  end

  defp register_poc(handle \\ nil) do
    handle
    |> register_user()
    |> Ash.update!(%{role: :poc}, action: :set_role, authorize?: false)
  end

  describe ":set_role authorization" do
    test "a POC can change another user's role" do
      poc = register_poc()
      other = register_user()

      updated = Accounts.set_user_role!(other, :supporter, actor: poc)
      assert updated.role == :supporter
    end

    test "a non-POC cannot change roles" do
      register_user()
      supporter = register_user()
      target = register_user()

      assert {:error, %Forbidden{}} =
               Accounts.set_user_role(target, :poc, actor: supporter)
    end
  end

  describe "self-promotion is not possible via :update" do
    test "update does not accept role" do
      register_user()
      user = register_user()

      assert {:error, %Invalid{}} =
               Ash.update(user, %{role: :poc}, action: :update, actor: user)
    end
  end

  describe "list authorization" do
    test "a POC sees all users" do
      poc = register_poc()
      # The test database is seeded, so compare against the whole table rather
      # than a fixed count.
      register_user()
      register_user()

      assert length(Accounts.list_users!(actor: poc)) ==
               Ash.count!(User, authorize?: false)
    end

    test "a non-POC sees only themselves" do
      register_user()
      supporter = register_user()

      assert [only] = Accounts.list_users!(actor: supporter)
      assert only.id == supporter.id
    end
  end

  describe ":search" do
    setup do
      # The test database is seeded, so the handles carry a tag no seed shares.
      tag = "s#{System.unique_integer([:positive])}"

      poc = register_poc("#{tag}poc")
      supporter = "#{tag}supporter" |> register_user() |> set_role(:supporter)

      member =
        "#{tag}member"
        |> register_user()
        |> Ash.update!(%{name: "#{tag} Named Member"}, action: :update, authorize?: false)

      hex_user =
        Varsel.Fixtures.sign_in_with_hex("#{tag}hexer", System.unique_integer([:positive]))

      %{tag: tag, poc: poc, supporter: supporter, member: member, hex_user: hex_user}
    end

    test "with no query lists everyone, points of contact and supporters first", ctx do
      ids = nil |> search(ctx.poc) |> Enum.map(& &1.id)

      assert length(ids) == Ash.count!(User, authorize?: false)
      position = &Enum.find_index(ids, fn id -> id == &1.id end)
      assert position.(ctx.poc) < position.(ctx.supporter)
      assert position.(ctx.supporter) < position.(ctx.member)
    end

    test "with a query lists every match", ctx do
      ids = ctx.tag |> search(ctx.poc) |> Enum.map(& &1.id)

      assert Enum.sort(ids) ==
               Enum.sort([ctx.poc.id, ctx.supporter.id, ctx.member.id, ctx.hex_user.id])
    end

    test "matches the name and either provider handle, ignoring case", ctx do
      # Every handle here starts with the same tag, so the others match by
      # similarity too. The best match leads.
      assert [found | _similar] = search("#{ctx.tag}HEX", ctx.poc)
      assert found.id == ctx.hex_user.id

      assert [found | _similar] = search("#{ctx.tag}MEMBER", ctx.poc)
      assert found.id == ctx.member.id

      assert [found] = search("named member", ctx.poc)
      assert found.id == ctx.member.id
    end

    test "leaves out the excluded ids", ctx do
      ids =
        ctx.tag
        |> Accounts.search_users!(%{exclude_ids: [ctx.poc.id, ctx.member.id]},
          actor: ctx.poc
        )
        |> Enum.map(& &1.id)

      assert Enum.sort(ids) == Enum.sort([ctx.supporter.id, ctx.hex_user.id])
    end

    # Neither has a trigram, so only an unescaped wildcard would match.
    test "escapes the pattern characters a query may contain", ctx do
      assert [] = Accounts.search_users!("%", actor: ctx.poc)
      assert [] = Accounts.search_users!("_", actor: ctx.poc)
    end

    test "a non-POC finds only themselves", ctx do
      assert [only] = search(ctx.tag, ctx.supporter)
      assert only.id == ctx.supporter.id
      assert [] = search("#{ctx.tag}member", ctx.supporter)
    end

    test "matches a word that is spelled a little differently", ctx do
      user =
        "#{ctx.tag}knight"
        |> register_user()
        |> Ash.update!(%{name: "Don Quixote"}, action: :update, authorize?: false)

      assert [found] = search("Quixotte", ctx.poc)
      assert found.id == user.id
    end

    test "lists the best match first", ctx do
      assert [first | _rest] = search("#{ctx.tag}supporter", ctx.poc)
      assert first.id == ctx.supporter.id
    end

    test "matches the notification email for a POC", ctx do
      assert [found] = search(email(ctx.member), ctx.poc)
      assert found.id == ctx.member.id
    end

    # The credit resolution reads every user, but not their emails or roles.
    test "matches and orders by no field the actor may not see on every user", ctx do
      claim = Varsel.Service.identity_claim()

      assert [] = search(email(ctx.member), claim)

      by_name =
        User
        |> Ash.Query.sort(display_name: :asc, id: :asc)
        |> Ash.read!(authorize?: false)
        |> Enum.map(& &1.id)

      assert nil |> search(claim) |> Enum.map(& &1.id) == by_name
    end

    defp email(user) do
      User
      |> Ash.get!(user.id, authorize?: false)
      |> Map.fetch!(:notification_email)
      |> to_string()
    end

    defp search(query, actor) do
      Accounts.search_users!(query, actor: actor, load: [:display_name])
    end

    defp set_role(user, role) do
      Ash.update!(user, %{role: role}, action: :set_role, authorize?: false)
    end
  end

  describe "avatar_url" do
    test "prefers the linked GitHub account's picture" do
      user = "octocat" |> register_user() |> Ash.load!([:avatar_url], authorize?: false)

      assert user.avatar_url == "https://github.com/octocat.png"
    end

    test "falls back to a Gravatar of the notification email" do
      user =
        User
        |> Ash.Changeset.for_create(
          :register_with_hex,
          %{
            user_info: %{
              "sub" => "hexer",
              "preferred_username" => "hexer",
              "name" => "Hexer",
              # Gravatar keys on the lowercased, trimmed address, so this must
              # hash the same as "hexer@example.com".
              "email" => "  Hexer@Example.COM  "
            },
            oauth_tokens: %{"access_token" => "token"}
          },
          authorize?: false
        )
        |> Ash.create!()
        |> Ash.load!([:avatar_url], authorize?: false)

      digest = :md5 |> :crypto.hash("hexer@example.com") |> Base.encode16(case: :lower)

      assert user.avatar_url == "https://www.gravatar.com/avatar/#{digest}?d=mp"
    end

    test "is nil with neither a GitHub account nor an address to key on" do
      user =
        User
        |> Ash.Changeset.for_create(
          :register_with_hex,
          %{
            user_info: %{"sub" => "ghost", "preferred_username" => "ghost", "name" => "Ghost"},
            oauth_tokens: %{"access_token" => "token"}
          },
          authorize?: false
        )
        |> Ash.create!()
        |> Ash.load!([:avatar_url], authorize?: false)

      assert user.avatar_url == nil
    end
  end

  describe ":update_notification_settings authorization" do
    test "a user updates their own notification settings" do
      user = register_user()

      updated =
        Accounts.update_user_notification_settings!(
          user,
          %{
            notification_email_mode: :daily_digest,
            notification_preferences: [
              %{kind: :comment_posted, in_app: false, email: true}
            ]
          },
          actor: user
        )

      assert updated.notification_email_mode == :daily_digest

      assert [%Preference{kind: :comment_posted, in_app: false, email: true}] =
               updated.notification_preferences
    end

    test "a non-POC cannot update another user's notification settings" do
      user = register_user()
      other = register_user()

      assert {:error, %Forbidden{}} =
               Accounts.update_user_notification_settings(
                 other,
                 %{notification_email_mode: :daily_digest},
                 actor: user
               )
    end

    test "a POC cannot update another user's notification settings either" do
      poc = register_poc()
      other = register_user()

      assert {:error, %Forbidden{}} =
               Accounts.update_user_notification_settings(
                 other,
                 %{notification_email_mode: :daily_digest},
                 actor: poc
               )
    end

    test "rejects duplicate kinds in notification_preferences" do
      user = register_user()

      assert {:error, %Invalid{}} =
               Accounts.update_user_notification_settings(
                 user,
                 %{
                   notification_preferences: [
                     %{kind: :comment_posted, in_app: false, email: true},
                     %{kind: :comment_posted, in_app: true, email: false}
                   ]
                 },
                 actor: user
               )
    end
  end
end
