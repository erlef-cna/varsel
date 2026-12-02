# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Accounts.PaperTrailTest do
  use Varsel.DataCase, async: true

  alias Varsel.Accounts.Token
  alias Varsel.Accounts.User
  alias Varsel.Accounts.UserIdentity

  defp register_user(handle \\ nil) do
    handle = handle || "user#{System.unique_integer([:positive])}"
    sub = System.unique_integer([:positive])

    User
    |> Ash.Changeset.for_create(
      :register_with_github,
      %{
        user_info: %{
          "sub" => sub,
          "preferred_username" => handle,
          "name" => "Test User",
          "email" => Varsel.Fixtures.email(handle, sub)
        },
        oauth_tokens: %{"access_token" => "gho_secret_token", "refresh_token" => "ghr_secret"}
      },
      authorize?: false
    )
    |> Ash.create!(authorize?: false)
  end

  test "registering via GitHub creates a user version" do
    user = register_user()

    versions =
      user
      |> Ash.load!([:paper_trail_versions], authorize?: false)
      |> Map.fetch!(:paper_trail_versions)

    assert [version] = versions
    assert version.version_action_name == :register_with_github
    assert version.changes["name"] == user.name
    # Addresses stay out of the trail; see Varsel.PaperTrailTest.
    refute Map.has_key?(version.changes, "notification_email")
  end

  test "changing a user's role records the change and the acting user" do
    user = register_user()
    poc = register_user()
    poc = Ash.update!(poc, %{role: :poc}, action: :set_role, authorize?: false)

    Ash.update!(user, %{role: :supporter}, action: :set_role, actor: poc)

    versions =
      user
      |> Ash.load!([:paper_trail_versions], authorize?: false)
      |> Map.fetch!(:paper_trail_versions)

    update_version = Enum.find(versions, &(&1.version_action_name == :set_role))
    assert update_version.changes == %{"role" => "supporter"}
    assert update_version.user_id == poc.id
  end

  test "a session's version leaves out where it was signed in from" do
    user = register_user()
    details = %{"user_agent" => "Mozilla/5.0 (Macintosh) Chrome/141", "ip" => "198.51.100.4"}

    {:ok, _token, %{"jti" => jti}} =
      AshAuthentication.Jwt.token_for_user(user, %{}, context: %{shared: %{sign_in_details: details}})

    assert %{extra_data: ^details} = Ash.get!(Token, jti, authorize?: false)

    stored =
      Token.Version
      |> Ash.read!(authorize?: false)
      |> Enum.filter(&(&1.version_action_name == :store_token))

    assert stored != []

    for version <- stored do
      refute Map.has_key?(version.changes, "extra_data")
      assert %{"purpose" => "user"} = version.changes
    end
  end

  test "user identity versions never contain OAuth tokens" do
    register_user()

    versions = Ash.read!(UserIdentity.Version, authorize?: false)
    assert versions != []

    for version <- versions do
      refute Map.has_key?(version.changes, "access_token")
      refute Map.has_key?(version.changes, "access_token_expires_at")
      refute Map.has_key?(version.changes, "refresh_token")
      refute Map.has_key?(version.changes, "encrypted_access_token")
      refute Map.has_key?(version.changes, "encrypted_refresh_token")
      refute "gho_secret_token" in Map.values(version.changes)
      refute "ghr_secret" in Map.values(version.changes)
    end
  end
end
