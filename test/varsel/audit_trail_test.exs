# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.AuditTrailTest do
  use Varsel.DataCase, async: true

  alias Ash.Error.Forbidden
  alias Varsel.Accounts
  alias Varsel.Accounts.User
  alias Varsel.AuditTrail
  alias Varsel.AuditTrail.Retention
  alias Varsel.AuditTrail.Retention.Actions.Purge
  alias Varsel.AuditTrail.VersionRetention
  alias Varsel.Cases.Case
  alias Varsel.Fixtures

  # A version's timestamp is a create timestamp that no action accepts, so
  # the test ages the row in the table.
  defp age(%resource{id: id}, days) do
    table = AshPostgres.DataLayer.Info.table(resource)

    Varsel.Repo.query!(
      "UPDATE #{table} SET version_inserted_at = now() - make_interval(days => $2) WHERE id = $1",
      [Ecto.UUID.dump!(id), days]
    )
  end

  defp versions(resource, source_id) do
    resource
    |> Ash.read!(authorize?: false)
    |> Enum.filter(&(&1.version_source_id == source_id))
    |> Enum.sort_by(& &1.version_inserted_at, DateTime)
  end

  defp purge do
    Oban.drain_queue(queue: :default, with_recursion: true)
    Oban.insert!(Retention.PurgeWorker.new(%{}))

    assert %{success: 1, failure: 0} = Oban.drain_queue(queue: :default)
  end

  describe "the version resources" do
    test "every versioned resource has the retention action" do
      resources = Purge.version_resources()

      assert User.Version in resources
      assert Case.Version in resources

      named_version =
        for domain <- Application.fetch_env!(:varsel, :ash_domains),
            resource <- Ash.Domain.Info.resources(domain),
            resource |> Module.split() |> List.last() == "Version",
            do: resource

      assert Enum.sort(resources) == Enum.sort(named_version)

      for resource <- resources do
        assert %{type: :destroy} = Ash.Resource.Info.action(resource, VersionRetention.action()),
               "#{inspect(resource)} lacks the retention action"
      end
    end

    test "a version resource notifies nobody and records no version of its own" do
      for resource <- Purge.version_resources() do
        assert Ash.Resource.Info.notifiers(resource) == []
        refute AshPaperTrail.Resource in Spark.extensions(resource)
      end
    end
  end

  describe ":purge" do
    test "deletes the versions older than the retention period and keeps the rest" do
      poc = Fixtures.register_user("audit_trail_poc", :poc)
      user = Fixtures.register_user("audit_trail_user")
      Accounts.set_user_role!(user, :supporter, actor: poc)
      case_record = Fixtures.open_case(poc, %{title: "First title"})
      case_record = Varsel.Cases.edit_case!(case_record, %{title: "Second title"}, actor: poc)

      assert [user_old, user_recent | _rest] = versions(User.Version, user.id)
      assert [case_old, case_recent | _rest] = versions(Case.Version, case_record.id)

      age(user_old, 32)
      age(user_recent, 27)
      age(case_old, 32)
      age(case_recent, 27)

      purge()

      user_kept = Enum.map(versions(User.Version, user.id), & &1.id)
      refute user_old.id in user_kept
      assert user_recent.id in user_kept

      case_kept = Enum.map(versions(Case.Version, case_record.id), & &1.id)
      refute case_old.id in case_kept
      assert case_recent.id in case_kept

      assert %{role: :supporter} = Ash.get!(User, user.id, authorize?: false)
      assert %{title: "Second title"} = Ash.get!(Case, case_record.id, authorize?: false)
    end

    test "nobody runs it directly" do
      poc = Fixtures.register_user("audit_trail_poc", :poc)

      for actor <- [nil, poc] do
        refute AuditTrail.can_purge_audit_trail?(actor)
        assert {:error, %Forbidden{}} = AuditTrail.purge_audit_trail(actor: actor)
      end
    end
  end
end
