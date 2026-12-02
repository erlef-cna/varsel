# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.CVE.CveRecordPolicyTest do
  use Varsel.DataCase, async: false

  alias Ash.Error.Forbidden
  alias Varsel.Accounts.User
  alias Varsel.CVE
  alias Varsel.CVE.CveRecord
  alias Varsel.CVE.MitreCveApi

  @year Date.utc_today().year

  setup do
    Application.put_env(:varsel, :hex_stub_packages, ["test_lib"])
    on_exit(fn -> Application.delete_env(:varsel, :hex_stub_packages) end)
  end

  defp register_user(handle) do
    sub = System.unique_integer([:positive])

    Ash.create!(
      User,
      %{
        user_info: %{
          "sub" => sub,
          "preferred_username" => handle,
          "name" => handle,
          "email" => Varsel.Fixtures.email(handle, sub)
        },
        oauth_tokens: %{"access_token" => "gho_token"}
      },
      action: :register_with_github,
      authorize?: false
    )
  end

  # The first-ever user auto-becomes POC, so make one throwaway POC first, then
  # build the actors we actually want with explicit roles.
  defp actors do
    register_user("bootstrap_poc")

    poc =
      "poc" |> register_user() |> Ash.update!(%{role: :poc}, action: :set_role, authorize?: false)

    supporter =
      "supporter"
      |> register_user()
      |> Ash.update!(%{role: :supporter}, action: :set_role, authorize?: false)

    {poc, supporter}
  end

  defp reservation_json(cve_id) do
    %{
      "cve_id" => cve_id,
      "cve_year" => to_string(@year),
      "owning_cna" => "EEF",
      "reserved" => "#{@year}-01-01T00:00:00.000Z",
      "state" => "RESERVED"
    }
  end

  defp reserved_record(cve_id) do
    Ash.create!(CveRecord, %{reservation_json: reservation_json(cve_id)},
      action: :reserve,
      authorize?: false
    )
  end

  defp published_record(cve_id) do
    cve_json = %{
      "dataType" => "CVE_RECORD",
      "dataVersion" => "5.1",
      "cveMetadata" => %{"cveId" => cve_id, "state" => "PUBLISHED"},
      "containers" => %{"cna" => %{"title" => "#{cve_id} title"}}
    }

    Ash.create!(CveRecord, %{cve_json: cve_json}, action: :import, authorize?: false)
  end

  # A schema-valid record: unlike :import, the :update action validates the
  # full CVE record schema, so the minimal fixture above won't do.
  defp valid_published_record(cve_id) do
    org_id = "b33eab0a-aa47-4189-b7ec-b71bbfeee3e3"

    cve_json = %{
      "dataType" => "CVE_RECORD",
      "dataVersion" => "5.1",
      "cveMetadata" => %{
        "cveId" => cve_id,
        "assignerOrgId" => org_id,
        "assignerShortName" => "EEF",
        "state" => "PUBLISHED",
        "datePublished" => "#{@year}-01-02T12:00:00.000Z",
        "dateUpdated" => "#{@year}-01-02T12:00:00.000Z"
      },
      "containers" => %{
        "cna" => %{
          "providerMetadata" => %{"orgId" => org_id},
          "title" => "Test vulnerability",
          "descriptions" => [
            %{"lang" => "en", "value" => "A test vulnerability allowing denial of service."}
          ],
          "affected" => [
            %{
              "vendor" => "Erlang Ecosystem Foundation",
              "product" => "test_lib",
              "packageURL" => "pkg:hex/test_lib",
              "defaultStatus" => "unaffected",
              "versions" => [
                %{
                  "version" => "0",
                  "lessThan" => "1.2.3",
                  "status" => "affected",
                  "versionType" => "semver"
                }
              ]
            }
          ],
          "references" => [%{"url" => "https://example.com/advisory"}],
          "metrics" => [
            %{
              "cvssV4_0" => %{
                "version" => "4.0",
                "vectorString" => "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
                "baseScore" => 8.7,
                "baseSeverity" => "HIGH"
              }
            }
          ],
          "problemTypes" => [
            %{
              "descriptions" => [
                %{
                  "cweId" => "CWE-400",
                  "description" => "CWE-400",
                  "lang" => "en",
                  "type" => "CWE"
                }
              ]
            }
          ],
          "impacts" => [
            %{
              "capecId" => "CAPEC-125",
              "descriptions" => [%{"lang" => "en", "value" => "CAPEC-125"}]
            }
          ]
        }
      }
    }

    Ash.create!(CveRecord, %{cve_json: cve_json}, action: :import, authorize?: false)
  end

  describe ":list_all read policy" do
    test "a POC sees records in every state" do
      {poc, _supporter} = actors()
      reserved_record("CVE-#{@year}-0001")
      published_record("CVE-#{@year}-0002")

      states = poc |> then(&CVE.list_all_cve_records!(actor: &1)) |> Enum.map(& &1.state)

      assert :reserved in states
      assert :published in states
    end

    test "a non-POC actor is filtered down to published records" do
      {_poc, supporter} = actors()
      reserved_record("CVE-#{@year}-0003")
      published_record("CVE-#{@year}-0004")

      states = supporter |> then(&CVE.list_all_cve_records!(actor: &1)) |> Enum.map(& &1.state)

      assert states == [:published]
    end

    test "an anonymous actor is filtered down to published records" do
      actors()
      reserved_record("CVE-#{@year}-0005")
      published_record("CVE-#{@year}-0006")

      states = [actor: nil] |> CVE.list_all_cve_records!() |> Enum.map(& &1.state)

      assert states == [:published]
    end

    # The merged /cves console surfaces rejected and pending_update records to
    # POCs — this pins that the read POLICY (not template hiding) keeps them
    # away from everyone else.
    test "rejected and pending_update records stay POC-only" do
      {poc, supporter} = actors()

      "CVE-#{@year}-0015"
      |> reserved_record()
      |> Ash.update!(%{rejection_reason: "seed"}, action: :mark_rejected, authorize?: false)

      published = valid_published_record("CVE-#{@year}-12345")

      updated_json = put_in(published.cve_json, ["containers", "cna", "title"], "Edited title")
      Ash.update!(published, %{cve_json: updated_json}, action: :update, authorize?: false)

      for actor <- [supporter, nil] do
        states = [actor: actor] |> CVE.list_all_cve_records!() |> Enum.map(& &1.state)
        assert states == [], "expected no visible records for #{inspect(actor)}"
      end

      poc_states = [actor: poc] |> CVE.list_all_cve_records!() |> Enum.map(& &1.state)
      assert :rejected in poc_states
      assert :pending_update in poc_states
    end
  end

  describe "admin action authorization (hermetic via Ash.can?)" do
    test "a POC can assign, request_publish, update, and reject" do
      {poc, _supporter} = actors()
      reserved = reserved_record("CVE-#{@year}-0007")
      published = published_record("CVE-#{@year}-0008")

      assert Ash.can?({reserved, :assign}, poc)
      assert Ash.can?({reserved, :withhold}, poc)
      assert Ash.can?({reserved, :reject}, poc)
      assert Ash.can?({published, :update}, poc)
    end

    test "a supporter cannot assign, update, or reject" do
      {_poc, supporter} = actors()
      reserved = reserved_record("CVE-#{@year}-0009")
      published = published_record("CVE-#{@year}-0010")

      refute Ash.can?({reserved, :assign}, supporter)
      refute Ash.can?({reserved, :withhold}, supporter)
      refute Ash.can?({reserved, :reject}, supporter)
      refute Ash.can?({published, :update}, supporter)
    end

    test "an anonymous actor cannot assign, update, or reject" do
      actors()
      reserved = reserved_record("CVE-#{@year}-0011")
      published = published_record("CVE-#{@year}-0012")

      refute Ash.can?({reserved, :assign}, nil)
      refute Ash.can?({published, :update}, nil)
    end
  end

  describe "the worker actions" do
    test "nobody publishes or pushes an update directly" do
      {poc, supporter} = actors()
      user = register_user("no_role")
      record = published_record("CVE-#{@year}-0016")

      for actor <- [nil, user, supporter, poc] do
        refute CVE.can_publish_cve_record?(actor, record)
        refute CVE.can_push_cve_record_update?(actor, record)

        assert {:error, %Forbidden{}} = CVE.publish_cve_record(record, actor: actor)
        assert {:error, %Forbidden{}} = CVE.push_cve_record_update(record, actor: actor)
      end
    end
  end

  describe "the pool sync" do
    test "a POC-triggered sync rejects an ID that MITRE rejected" do
      {poc, _supporter} = actors()
      reserved_record("CVE-#{@year}-8001")

      Req.Test.stub(MitreCveApi, fn conn ->
        conn = Plug.Conn.fetch_query_params(conn)

        case {conn.method, conn.query_params["state"], conn.query_params["page"]} do
          {"GET", "RESERVED", _page} ->
            Req.Test.json(conn, %{"cve_ids" => []})

          {"GET", "REJECTED", "1"} ->
            Req.Test.json(conn, %{"cve_ids" => [%{"cve_id" => "CVE-#{@year}-8001"}]})

          {"GET", "REJECTED", _page} ->
            Req.Test.json(conn, %{"cve_ids" => []})
        end
      end)

      CVE.sync_reserved_cves_from_mitre!(%{}, actor: poc)

      assert [%{state: :rejected}] = Ash.read!(CveRecord, authorize?: false)
    end

    test "the scheduled sync rejects an ID that MITRE rejected" do
      reserved_record("CVE-#{@year}-8002")

      Req.Test.stub(MitreCveApi, fn conn ->
        conn = Plug.Conn.fetch_query_params(conn)

        case {conn.method, conn.query_params["state"], conn.query_params["page"]} do
          {"GET", "RESERVED", _page} ->
            Req.Test.json(conn, %{"cve_ids" => []})

          {"GET", "REJECTED", "1"} ->
            Req.Test.json(conn, %{"cve_ids" => [%{"cve_id" => "CVE-#{@year}-8002"}]})

          {"GET", "REJECTED", _page} ->
            Req.Test.json(conn, %{"cve_ids" => []})
        end
      end)

      Oban.insert!(CveRecord.SyncReservedFromMitreWorker.new(%{}))

      assert %{success: 1, failure: 0} = Oban.drain_queue(queue: :cve_pool)
      assert [%{state: :rejected}] = Ash.read!(CveRecord, authorize?: false)
    end

    test "nobody marks a record rejected directly" do
      {poc, supporter} = actors()
      user = register_user("no_role")
      record = reserved_record("CVE-#{@year}-8003")

      for actor <- [nil, user, supporter, poc] do
        refute CVE.can_mark_cve_record_rejected?(actor, record, %{rejection_reason: "x"})

        assert {:error, %Forbidden{}} =
                 CVE.mark_cve_record_rejected(record, %{rejection_reason: "x"}, actor: actor)
      end

      assert [%{state: :reserved}] = Ash.read!(CveRecord, authorize?: false)
    end
  end

  describe "public read is unchanged" do
    test ":list_published still returns only published records for anyone" do
      actors()
      reserved_record("CVE-#{@year}-0013")
      published_record("CVE-#{@year}-0014")

      states = [actor: nil] |> CVE.list_published_cve_records!() |> Enum.map(& &1.state)

      assert states == [:published]
    end
  end
end
