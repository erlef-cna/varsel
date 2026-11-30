# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Predisclosure.SelectorTest do
  use Varsel.DataCase, async: false

  alias Ash.Error.Forbidden
  alias Ash.Error.Invalid
  alias Varsel.Cases
  alias Varsel.Cases.Case
  alias Varsel.Fixtures
  alias Varsel.Notifications.Notification
  alias Varsel.Predisclosure
  alias Varsel.Predisclosure.Selector

  require Ash.Query

  describe "glob_match?/2" do
    test "a star matches any run of characters, the rest is literal and case-sensitive" do
      assert Selector.glob_match?("pkg:hex/phoenix*", "pkg:hex/phoenix_live_view")
      assert Selector.glob_match?("pkg:hex/phoenix*", "pkg:hex/phoenix")
      assert Selector.glob_match?("https://github.com/*/acme", "https://github.com/erlef/acme")
      refute Selector.glob_match?("pkg:hex/phoenix", "pkg:hex/phoenix_live_view")
      refute Selector.glob_match?("pkg:hex/Phoenix*", "pkg:hex/phoenix")
      refute Selector.glob_match?("pkg:hex/a.c", "pkg:hex/abc")
    end
  end

  describe "takes?/3" do
    @now ~U[2026-06-01 12:00:00Z]

    defp list(attrs \\ %{}) do
      Map.merge(
        %{
          purl_patterns: ["pkg:hex/acme*"],
          repo_url_patterns: [],
          max_tlp: :green,
          max_lead: nil
        },
        attrs
      )
    end

    defp facts(attrs \\ %{}) do
      Map.merge(
        %{
          purls: ["pkg:hex/acme_lib"],
          repo_urls: [],
          tlp_label: :green,
          planned_disclosure_at: nil
        },
        attrs
      )
    end

    test "needs a matching package" do
      assert Selector.takes?(list(), facts(), @now)
      refute Selector.takes?(list(), facts(%{purls: ["pkg:hex/other"]}), @now)

      assert Selector.takes?(
               list(%{purl_patterns: [], repo_url_patterns: ["https://github.com/acme/*"]}),
               facts(%{purls: [], repo_urls: ["https://github.com/acme/acme_lib"]}),
               @now
             )
    end

    test "takes no case more restricted than its maximum TLP" do
      assert Selector.takes?(list(%{max_tlp: :amber}), facts(%{tlp_label: :green}), @now)
      assert Selector.takes?(list(%{max_tlp: :amber}), facts(%{tlp_label: :amber}), @now)
      refute Selector.takes?(list(%{max_tlp: :amber}), facts(%{tlp_label: :amber_strict}), @now)
      refute Selector.takes?(list(), facts(%{tlp_label: :red}), @now)
    end

    test "with a maximum lead, takes a case only once its planned date is near enough" do
      lead = list(%{max_lead: Duration.new!(day: 7)})

      assert Selector.takes?(
               lead,
               facts(%{planned_disclosure_at: ~U[2026-06-05 12:00:00Z]}),
               @now
             )

      assert Selector.takes?(
               lead,
               facts(%{planned_disclosure_at: ~U[2026-06-08 12:00:00Z]}),
               @now
             )

      refute Selector.takes?(
               lead,
               facts(%{planned_disclosure_at: ~U[2026-06-30 12:00:00Z]}),
               @now
             )

      refute Selector.takes?(lead, facts(%{planned_disclosure_at: nil}), @now)
      assert Selector.takes?(list(), facts(%{planned_disclosure_at: nil}), @now)
    end
  end

  describe "selector lists" do
    setup do
      Application.put_env(:varsel, :hex_stub_packages, ["acme_lib"])
      on_exit(fn -> Application.delete_env(:varsel, :hex_stub_packages) end)

      poc = Fixtures.register_user("selector_poc_#{System.unique_integer([:positive])}", :poc)
      subscriber = Fixtures.register_user("selector_sub_#{System.unique_integer([:positive])}")

      list =
        Predisclosure.create_predisclosure_list!(
          "Acme users #{System.unique_integer([:positive])}",
          %{kind: :selector, purl_patterns: ["pkg:hex/acme*"]},
          actor: poc
        )

      Predisclosure.subscribe_to_predisclosure_list!(list.id, subscriber.id, actor: poc)
      case_record = Fixtures.open_case(poc)
      package = Fixtures.add_affected_package(poc, case_record)

      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: :hex,
          name: "acme_lib"
        },
        actor: poc
      )

      %{poc: poc, subscriber: subscriber, list: list, case: case_record}
    end

    defp sync do
      AshOban.Test.schedule_and_run_triggers({Case, :sync_predisclosure_lists},
        scheduled_actions?: false
      )

      Oban.drain_queue(queue: :predisclosure, with_recursion: true)
      Oban.drain_queue(queue: :default, with_recursion: true)
    end

    defp lists_of(case_record, poc) do
      case_record
      |> Ash.load!(:predisclosure_lists, actor: poc)
      |> Map.fetch!(:predisclosure_lists)
      |> Enum.map(& &1.id)
    end

    defp tlp(case_record, poc, label) do
      Cases.edit_case!(Ash.reload!(case_record, actor: poc), %{tlp: %{label: label}}, actor: poc)
    end

    test "a TLP:RED case stays off; lowering its TLP shares it on the next sync", %{
      poc: poc,
      subscriber: subscriber,
      list: list,
      case: case_record
    } do
      sync()
      assert lists_of(case_record, poc) == []
      assert {:error, _not_found} = Cases.get_case(case_record.id, actor: subscriber)

      tlp(case_record, poc, :green)
      sync()

      assert lists_of(case_record, poc) == [list.id]
      assert {:ok, _read} = Cases.get_case(case_record.id, actor: subscriber)

      assert [%Notification{}] =
               Notification
               |> Ash.Query.filter(user_id == ^subscriber.id and kind == :case_shared)
               |> Ash.read!(authorize?: false)
    end

    test "editing the case queues the sync on its own", %{poc: poc, list: list, case: case_record} do
      tlp(case_record, poc, :green)
      Oban.drain_queue(queue: :predisclosure, with_recursion: true)

      assert lists_of(case_record, poc) == [list.id]
    end

    test "adding a matching package queues the sync on its own", %{poc: poc, list: list} do
      Predisclosure.configure_predisclosure_list!(
        list,
        %{repo_url_patterns: ["https://github.com/acme/*"]},
        actor: poc
      )

      case_record = poc |> Fixtures.open_case() |> tlp(poc, :green)
      sync()
      assert lists_of(case_record, poc) == []

      Fixtures.add_affected_package(poc, case_record, %{
        repo_url: "https://github.com/acme/acme_lib"
      })

      Oban.drain_queue(queue: :predisclosure, with_recursion: true)

      assert lists_of(case_record, poc) == [list.id]
    end

    test "a shared case stays on the list when it stops matching", %{
      poc: poc,
      list: list,
      case: case_record
    } do
      tlp(case_record, poc, :green)
      sync()
      tlp(case_record, poc, :red)
      sync()

      assert lists_of(case_record, poc) == [list.id]
    end

    test "a maximum lead holds a case back until its planned date is near", %{
      poc: poc,
      list: list,
      case: case_record
    } do
      Predisclosure.configure_predisclosure_list!(list, %{max_lead: "P7D"}, actor: poc)
      case_record = tlp(case_record, poc, :green)
      sync()
      assert lists_of(case_record, poc) == []

      far = DateTime.utc_now() |> DateTime.shift(day: 30) |> DateTime.truncate(:second)
      case_record = Cases.edit_case!(case_record, %{planned_disclosure_at: far}, actor: poc)
      sync()
      assert lists_of(case_record, poc) == []

      near = DateTime.utc_now() |> DateTime.shift(day: 3) |> DateTime.truncate(:second)
      Cases.edit_case!(case_record, %{planned_disclosure_at: near}, actor: poc)
      sync()
      assert lists_of(case_record, poc) == [list.id]
    end

    test "a POC neither adds nor removes a selector list by hand", %{
      poc: poc,
      list: list,
      case: case_record
    } do
      assert {:error, %Invalid{}} =
               Cases.set_case_predisclosure_lists(case_record, [list.id], actor: poc)

      tlp(case_record, poc, :green)
      sync()
      case_record = Ash.reload!(case_record, actor: poc)

      manual = Predisclosure.create_predisclosure_list!("Hand-picked", actor: poc)
      Cases.set_case_predisclosure_lists!(case_record, [manual.id], actor: poc)
      assert Enum.sort(lists_of(case_record, poc)) == Enum.sort([list.id, manual.id])

      Cases.set_case_predisclosure_lists!(case_record, [], actor: poc)
      assert lists_of(case_record, poc) == [list.id]
    end

    test "only the scheduler syncs", %{poc: poc, case: case_record} do
      assert {:error, %Forbidden{}} =
               case_record
               |> Ash.Changeset.for_update(:sync_predisclosure_lists, %{}, actor: poc)
               |> Ash.update()
    end
  end

  describe "list settings" do
    setup do
      %{poc: Fixtures.register_user("settings_poc", :poc)}
    end

    test "a selector list needs a pattern, and patterns their prefix", %{poc: poc} do
      assert {:error, %Invalid{}} =
               Predisclosure.create_predisclosure_list("Empty", %{kind: :selector}, actor: poc)

      assert {:error, %Invalid{}} =
               Predisclosure.create_predisclosure_list(
                 "Bad purl",
                 %{kind: :selector, purl_patterns: ["hex/acme"]},
                 actor: poc
               )

      assert {:error, %Invalid{}} =
               Predisclosure.create_predisclosure_list(
                 "Bad repo",
                 %{kind: :selector, repo_url_patterns: ["http://example.com/*"]},
                 actor: poc
               )

      assert {:ok, list} =
               Predisclosure.create_predisclosure_list(
                 "Fine",
                 %{
                   kind: :selector,
                   repo_url_patterns: ["https://github.com/acme/*"],
                   max_lead: "P14D"
                 },
                 actor: poc
               )

      assert %Duration{week: 2, day: 0, hour: 0} = list.max_lead
    end

    test "a manual list takes no patterns and no settings", %{poc: poc} do
      assert {:error, %Invalid{}} =
               Predisclosure.create_predisclosure_list(
                 "Manual",
                 %{purl_patterns: ["pkg:hex/acme"]},
                 actor: poc
               )

      manual = Predisclosure.create_predisclosure_list!("Manual", actor: poc)

      assert {:error, %Invalid{}} =
               Predisclosure.configure_predisclosure_list(manual, %{max_tlp: :amber}, actor: poc)
    end
  end
end
