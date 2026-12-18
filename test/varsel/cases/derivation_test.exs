# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.DerivationTest do
  use Varsel.DataCase, async: true

  alias Varsel.Cases
  alias Varsel.Cases.Derivation
  alias Varsel.Cases.Derivation.OtpVersionsTable
  alias Varsel.Fixtures
  alias Varsel.Test.GitHubApp
  alias Varsel.Test.StubGitBackend

  @repo "https://github.com/acme/acme_lib"
  @intro_sha String.duplicate("1", 40)
  @fix_sha String.duplicate("2", 40)
  @fix_sha_backport String.duplicate("3", 40)

  setup do
    poc = Fixtures.register_user("derivation_poc", :poc)
    case_record = Fixtures.open_case(poc)
    %{poc: poc, case: case_record}
  end

  # The channel the package's repo_url got when the package was added.
  defp repository_channel(package) do
    Enum.find(package.channels, &(&1.version_type == :git))
  end

  defp package_with_channels(poc, case_record, channels, events) do
    package = Fixtures.add_affected_package(poc, case_record, %{repo_url: @repo})

    # The repository gets its own channel when the package is added; the tests
    # reach it under :git, the way they name the other channels by purl type.
    repository =
      package
      |> Ash.load!(:channels, authorize?: false)
      |> Map.fetch!(:channels)
      |> List.first()

    channels =
      channels
      |> Map.new(fn {type, attrs} ->
        channel =
          Cases.add_package_channel!(
            Map.merge(
              %{
                case_id: case_record.id,
                affected_package_id: package.id,
                purl_type: to_string(type)
              },
              attrs
            ),
            actor: poc
          )

        {type, channel}
      end)
      |> Map.put(:git, repository)

    Enum.each(events, fn attrs ->
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end)

    {Ash.load!(package, [:channels, :version_events], authorize?: false), channels}
  end

  test "single fix: hex + git channels derive bounded ranges", %{poc: poc, case: case_record} do
    # intro predates every release, so it is contained by all of them; the fix
    # only landed in v2.10.0. affected = {0.1.0, 1.0.0} -> one range [0.1.0, 2.10.0).
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v0.1.0", "v1.0.0", "v2.10.0"],
      {@repo, @fix_sha} => ["v2.10.0"]
    })

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [{:hex, %{name: "acme_lib"}}],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["issues"] == []

    assert derivation["channels"][channels[:hex].id]["versions"] == [
             %{
               "version" => "0.1.0",
               "lessThan" => "2.10.0",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    # The repository's own channel, added with the package, carries the commits.
    assert derivation["channels"][channels[:git].id]["versions"] == [
             %{
               "version" => @intro_sha,
               "lessThan" => @fix_sha,
               "status" => "affected",
               "versionType" => "git"
             }
           ]

    assert derivation["cpe_matches"] == [
             %{"versionStartIncluding" => "0.1.0", "versionEndExcluding" => "2.10.0"}
           ]

    assert derivation["channels"][channels[:hex].id]["github_ranges"] == [
             %{
               "vulnerable_version_range" => ">= 0.1.0, < 2.10.0",
               "patched_versions" => ["2.10.0"]
             }
           ]

    assert derivation["channels"][channels[:git].id]["github_ranges"] == []
  end

  # ueberauth/ueberauth tags every package it holds as `<package>-v<version>`.
  test "the repository channel's tag prefix picks the package's tags in a monorepo", %{
    poc: poc,
    case: case_record
  } do
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["acme_lib-v0.6.1", "acme_lib-v0.7.0", "other-v0.7.0", "v0.6.1"],
      {@repo, @fix_sha} => ["acme_lib-v0.8.0", "other-v0.8.0", "v0.7.0"]
    })

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [{:hex, %{name: "acme_lib"}}],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    Cases.edit_package_channel!(channels[:git], %{tag_prefix: "acme_lib-v"}, actor: poc)
    package = Ash.load!(package, [:channels], authorize?: false)

    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["channels"][channels[:hex].id]["versions"] == [
             %{
               "version" => "0.6.1",
               "lessThan" => "0.8.0",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    assert derivation["channels"][channels[:git].id]["versions"] == [
             %{
               "version" => @intro_sha,
               "lessThan" => @fix_sha,
               "status" => "affected",
               "versionType" => "git"
             }
           ]
  end

  test "commits scoped to the repository channel bound the tag-derived channels", %{
    poc: poc,
    case: case_record
  } do
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v0.1.0", "v1.0.0", "v2.10.0"],
      {@repo, @fix_sha} => ["v2.10.0"]
    })

    {package, channels} =
      package_with_channels(poc, case_record, [{:hex, %{name: "acme_lib"}}], [])

    for attrs <- [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ] do
      Cases.add_version_event!(
        Map.merge(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            package_channel_id: channels[:git].id
          },
          attrs
        ),
        actor: poc
      )
    end

    package = Ash.load!(package, [:version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert [%{"version" => "0.1.0", "lessThan" => "2.10.0", "versionType" => "semver"}] =
             derivation["channels"][channels[:hex].id]["versions"]

    assert derivation["cpe_matches"] == [
             %{"versionStartIncluding" => "0.1.0", "versionEndExcluding" => "2.10.0"}
           ]
  end

  test "multi-branch fixes cut two bounded ranges", %{poc: poc, case: case_record} do
    # The intro predates every release, so it is contained everywhere. The 1.x
    # branch was fixed at v1.5.3 but that fix was NOT forward-ported, so the 2.x
    # line is re-affected until v2.1.0 fixes it. On the flat timeline that yields
    # two separate affected runs: [1.0.0, 1.5.3) and [2.0.0, 2.1.0).
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.0.0", "v1.5.3", "v2.0.0", "v2.1.0"],
      {@repo, @fix_sha} => ["v2.1.0"],
      {@repo, @fix_sha_backport} => ["v1.5.3"]
    })

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [{:hex, %{name: "acme_lib"}}],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha},
          %{event: :fixed, commit_sha: @fix_sha_backport}
        ]
      )

    assert {:ok, derivation} = Derivation.derive(package)

    # Two separate bounded ranges, ascending on the flat timeline.
    assert derivation["channels"][channels[:hex].id]["versions"] == [
             %{
               "version" => "1.0.0",
               "lessThan" => "1.5.3",
               "status" => "affected",
               "versionType" => "semver"
             },
             %{
               "version" => "2.0.0",
               "lessThan" => "2.1.0",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    # SHAs are not linearly orderable, so multiple fixes stay a changes[] chain.
    assert derivation["channels"][channels[:git].id]["versions"] == [
             %{
               "version" => @intro_sha,
               "lessThan" => "*",
               "status" => "affected",
               "versionType" => "git",
               "changes" => [
                 %{"at" => @fix_sha, "status" => "unaffected"},
                 %{"at" => @fix_sha_backport, "status" => "unaffected"}
               ]
             }
           ]

    assert derivation["cpe_matches"] == [
             %{"versionStartIncluding" => "1.0.0", "versionEndExcluding" => "1.5.3"},
             %{"versionStartIncluding" => "2.0.0", "versionEndExcluding" => "2.1.0"}
           ]

    assert derivation["channels"][channels[:hex].id]["github_ranges"] == [
             %{
               "vulnerable_version_range" => ">= 1.0.0, < 1.5.3",
               "patched_versions" => ["1.5.3"]
             },
             %{"vulnerable_version_range" => ">= 2.0.0, < 2.1.0", "patched_versions" => ["2.1.0"]}
           ]
  end

  # One line of history: the fix lands in v1.1.0, the flaw comes back in v1.3.0
  # and is fixed again in v2.0.0, so every later release also carries the older
  # fix.
  test "a fix older than a re-introduction does not close it", %{poc: poc, case: case_record} do
    reintro_sha = String.duplicate("4", 40)
    refix_sha = String.duplicate("5", 40)

    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.0.0", "v1.1.0", "v1.2.0", "v1.3.0", "v2.0.0"],
      {@repo, @fix_sha} => ["v1.1.0", "v1.2.0", "v1.3.0", "v2.0.0"],
      {@repo, reintro_sha} => ["v1.3.0", "v2.0.0"],
      {@repo, refix_sha} => ["v2.0.0"]
    })

    StubGitBackend.stub_commits(%{
      {@repo, @intro_sha} => [@fix_sha, reintro_sha, refix_sha],
      {@repo, @fix_sha} => [reintro_sha, refix_sha],
      {@repo, reintro_sha} => [refix_sha],
      {@repo, refix_sha} => []
    })

    {package, channels} =
      package_with_channels(poc, case_record, [{:hex, %{name: "acme_lib"}}], [
        %{event: :introduced, commit_sha: @intro_sha},
        %{event: :fixed, commit_sha: @fix_sha},
        %{event: :introduced, commit_sha: reintro_sha},
        %{event: :fixed, commit_sha: refix_sha}
      ])

    assert {:ok, derivation} = Derivation.derive(package)

    assert [
             %{"version" => "1.0.0", "lessThan" => "1.1.0"},
             %{"version" => "1.3.0", "lessThan" => "2.0.0"}
           ] = derivation["channels"][channels[:hex].id]["versions"]

    assert [
             %{"version" => @intro_sha, "lessThan" => @fix_sha},
             %{"version" => ^reintro_sha, "lessThan" => ^refix_sha}
           ] = derivation["channels"][channels[:git].id]["versions"]

    assert [
             %{"versionEndExcluding" => "1.1.0"},
             %{"versionStartIncluding" => "1.3.0", "versionEndExcluding" => "2.0.0"}
           ] =
             derivation["cpe_matches"]
  end

  test "a fix with no containing release is pending", %{poc: poc, case: case_record} do
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.0.0"],
      {@repo, @fix_sha} => []
    })

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [{:hex, %{name: "acme_lib"}}],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    assert {:ok, derivation} = Derivation.derive(package)

    # The version channel falls back to an open range and reports the pending fix.
    assert derivation["channels"][channels[:hex].id]["versions"] == [
             %{
               "version" => "1.0.0",
               "lessThan" => "*",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    assert derivation["channels"][channels[:hex].id]["pending"] == [@fix_sha]

    # The repository channel still bounds on the commit itself.
    assert derivation["channels"][channels[:git].id]["versions"] == [
             %{
               "version" => @intro_sha,
               "lessThan" => @fix_sha,
               "status" => "affected",
               "versionType" => "git"
             }
           ]
  end

  test "an unresolvable intro is reported unreleased on the derived channels", %{
    poc: poc,
    case: case_record
  } do
    # The intro is not stubbed, so it resolves to no tag; the universe still needs
    # the fix's release plus an extra tag so the timeline is non-empty.
    StubGitBackend.stub_tags(%{{@repo, @fix_sha} => ["v2.0.0"]})
    StubGitBackend.stub_all_tags(%{@repo => ["v1.0.0"]})

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [{:hex, %{name: "acme_lib"}}],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    assert {:ok, derivation} = Derivation.derive(package)
    assert derivation["issues"] == []
    assert derivation["channels"][channels[:hex].id]["unreleased_intros"] == [@intro_sha]
  end

  test "channel-scoped explicit events drive a service channel", %{poc: poc, case: case_record} do
    package =
      Fixtures.add_affected_package(poc, case_record, %{repo_url: nil, product: "acme.example"})

    channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          kind: :service,
          domain: "acme.example"
        },
        actor: poc
      )

    for attrs <- [
          %{event: :introduced, version: "2025-10-01", package_channel_id: channel.id},
          %{event: :fixed, version: "2026-01-19", package_channel_id: channel.id}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["channels"][channel.id]["versions"] == [
             %{
               "version" => "2025-10-01",
               "lessThan" => "2026-01-19",
               "status" => "affected",
               "versionType" => "date"
             }
           ]
  end

  # The hexpm shape of CVE-2026-21618: a repository with no releases, deployed
  # as a service. Its commits are the only versions a CPE range can name.
  test "a service deployed from its repository matches by commit and dates by commit", %{
    poc: poc,
    case: case_record
  } do
    StubGitBackend.stub_tags(%{{@repo, @intro_sha} => [], {@repo, @fix_sha} => []})
    StubGitBackend.stub_commits(%{{@repo, @intro_sha} => [@fix_sha], {@repo, @fix_sha} => []})

    StubGitBackend.stub_commit_dates(%{
      {@repo, @intro_sha} => ~U[2025-10-01 23:30:00Z],
      {@repo, @fix_sha} => ~U[2026-01-19 08:00:00Z]
    })

    {package, _channels} =
      package_with_channels(
        poc,
        case_record,
        [],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    service =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          kind: :service,
          domain: "acme.example"
        },
        actor: poc
      )

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)

    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["cpe_matches"] == [
             %{"versionStartIncluding" => @intro_sha, "versionEndExcluding" => @fix_sha}
           ]

    assert derivation["channels"][service.id]["versions"] == [
             %{
               "version" => "2025-10-01",
               "lessThan" => "2026-01-19",
               "status" => "affected",
               "versionType" => "date"
             }
           ]

    assert derivation["channels"][service.id]["issues"] == []
  end

  test "a service whose commits cannot be dated reports the commit", %{
    poc: poc,
    case: case_record
  } do
    StubGitBackend.stub_tags(%{{@repo, @intro_sha} => []})
    StubGitBackend.stub_commits(%{{@repo, @intro_sha} => []})
    StubGitBackend.stub_commit_dates(%{})

    {package, _channels} =
      package_with_channels(poc, case_record, [], [%{event: :introduced, commit_sha: @intro_sha}])

    service =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          kind: :service,
          domain: "acme.example"
        },
        actor: poc
      )

    package = Ash.load!(package, [:channels], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["channels"][service.id]["versions"] == []

    assert derivation["channels"][service.id]["issues"] == [
             "cannot date commit #{@intro_sha}: the commit does not exist in the repository"
           ]
  end

  test "OTP packages resolve per-application versions and emit both blocks on the git channel", %{
    poc: poc,
    case: case_record
  } do
    otp_repo = "https://github.com/erlang/otp"

    GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

    Req.Test.stub(OtpVersionsTable, fn conn ->
      Plug.Conn.send_resp(conn, 200, """
      OTP-27.3.4.1 : ssh-5.2.3.4 stdlib-6.2.2.1 # erts-15.2.7 :
      OTP-27.0 : ssh-5.2 stdlib-6.0 # erts-15.0 :
      OTP-26.2.5.13 : ssh-5.1.4.9 stdlib-5.2.3.4 # erts-14.2.5 :
      OTP-26.0 : ssh-5.0 stdlib-5.0 # erts-14.0 :
      """)
    end)

    on_exit(&OtpVersionsTable.reset/0)

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "Erlang",
        product: "OTP",
        repo_url: otp_repo
      })

    release_channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "software-id",
          namespace: "erlang.org",
          name: "otp",
          version_type: :otp
        },
        actor: poc
      )

    otp_channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "otp",
          name: "ssh",
          version_type: :otp
        },
        actor: poc
      )

    # The intro predates every release; the 27.x line is fixed at OTP-27.3.4.1 and
    # the 26.x line backported to OTP-26.2.5.13. Neither fix is on the other line,
    # so both maintenance lines stay affected up to their own fix -> two runs.
    StubGitBackend.stub_tags(%{
      {otp_repo, @intro_sha} => ["OTP-26.0", "OTP-26.2.5.13", "OTP-27.0", "OTP-27.3.4.1"],
      {otp_repo, @fix_sha} => ["OTP-27.3.4.1"],
      {otp_repo, @fix_sha_backport} => ["OTP-26.2.5.13"]
    })

    for attrs <- [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha},
          %{event: :fixed, commit_sha: @fix_sha_backport}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    # ssh's own versions, resolved through otp_versions.table. Two fixes on lines
    # the version scheme does not order become one open entry with a transition
    # each, not two ranges asserting a span between them.
    assert derivation["channels"][otp_channel.id]["versions"] == [
             %{
               "version" => "5.0",
               "lessThan" => "*",
               "status" => "affected",
               "versionType" => "otp",
               "changes" => [
                 %{"at" => "5.1.4.9", "status" => "unaffected"},
                 %{"at" => "5.2.3.4", "status" => "unaffected"}
               ]
             }
           ]

    # The software-id release channel carries the OTP release versions (bare).
    assert derivation["channels"][release_channel.id]["versions"] == [
             %{
               "version" => "26.0",
               "lessThan" => "*",
               "status" => "affected",
               "versionType" => "otp",
               "changes" => [
                 %{"at" => "26.2.5.13", "status" => "unaffected"},
                 %{"at" => "27.3.4.1", "status" => "unaffected"}
               ]
             }
           ]

    # The repository channel is commit SHAs alone — no release versions.
    assert [git_block] = derivation["channels"][repository_channel(package).id]["versions"]
    assert git_block["versionType"] == "git"
    assert git_block["version"] == @intro_sha
  end

  test "OTP application channels translate the release versions entered on the release channel",
       %{
         poc: poc,
         case: case_record
       } do
    GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

    Req.Test.stub(OtpVersionsTable, fn conn ->
      Plug.Conn.send_resp(conn, 200, """
      OTP-27.3.4.1 : ssh-5.2.3.4 stdlib-6.2.2.1 # erts-15.2.7 :
      OTP-27.0 : ssh-5.2 stdlib-6.0 # erts-15.0 :
      """)
    end)

    on_exit(&OtpVersionsTable.reset/0)

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "Erlang",
        product: "OTP",
        repo_url: "https://github.com/erlang/otp"
      })

    [release_channel, ssh_channel] =
      for attrs <- [
            %{purl_type: "software-id", namespace: "erlang.org", name: "otp", version_type: :otp},
            %{purl_type: "otp", name: "ssh", version_type: :otp}
          ] do
        Cases.add_package_channel!(
          Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
          actor: poc
        )
      end

    for attrs <- [%{event: :introduced, version: "27.0"}, %{event: :fixed, version: "27.3.4.1"}] do
      Cases.add_version_event!(
        Map.merge(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            package_channel_id: release_channel.id
          },
          attrs
        ),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert [%{"version" => "27.0", "lessThan" => "27.3.4.1"}] =
             derivation["channels"][release_channel.id]["versions"]

    assert derivation["channels"][ssh_channel.id]["versions"] == [
             %{
               "version" => "5.2",
               "lessThan" => "5.2.3.4",
               "status" => "affected",
               "versionType" => "otp"
             }
           ]
  end

  @otp_root_commit "84adefa331c4159d432d22840663c38f155cd4c1"

  for {label, explicit_version} <- [{"affected since creation (version \"0\")", "0"}] do
    test "an OTP root-commit intro with an explicit version (#{label}) is a single affected range, not an unknown split",
         %{poc: poc, case: case_record} do
      otp_repo = "https://github.com/erlang/otp"
      explicit_version = unquote(explicit_version)

      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      Req.Test.stub(OtpVersionsTable, fn conn ->
        Plug.Conn.send_resp(conn, 200, """
        OTP-26.2.5.15 : inets-9.1.0.1 ssh-5.2.11.9 :
        OTP-26.0 : inets-9.0 ssh-5.0 :
        """)
      end)

      on_exit(&OtpVersionsTable.reset/0)

      package =
        Fixtures.add_affected_package(poc, case_record, %{
          vendor: "Erlang",
          product: "OTP",
          repo_url: otp_repo
        })

      release_channel =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            purl_type: "software-id",
            namespace: "erlang.org",
            name: "otp",
            version_type: :otp
          },
          actor: poc
        )

      app_channel =
        Cases.add_package_channel!(
          %{
            case_id: case_record.id,
            affected_package_id: package.id,
            purl_type: "otp",
            name: "inets",
            version_type: :otp
          },
          actor: poc
        )

      # The root commit is contained in every release, R tags included; those are
      # not versions, so the explicit boundary heads the range.
      StubGitBackend.stub_tags(%{
        {otp_repo, @otp_root_commit} => [
          "OTP_R13B03",
          "OTP_R16B03-1",
          "OTP-26.0",
          "OTP-26.2.5.15"
        ],
        {otp_repo, @fix_sha} => ["OTP-26.2.5.15"]
      })

      for attrs <- [
            %{event: :introduced, commit_sha: @otp_root_commit, version: explicit_version},
            %{event: :fixed, commit_sha: @fix_sha}
          ] do
        Cases.add_version_event!(
          Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
          actor: poc
        )
      end

      package = Ash.load!(package, [:channels, :version_events], authorize?: false)
      assert {:ok, derivation} = Derivation.derive(package)

      # A single affected range from the POC's explicit boundary, not the
      # two-range "0 - <first release>: unknown" + "affected" split. One fix
      # needs no transition — `lessThan` says the same span without claiming
      # the versions above it.
      assert derivation["channels"][release_channel.id]["versions"] == [
               %{
                 "version" => explicit_version,
                 "lessThan" => "26.2.5.15",
                 "status" => "affected",
                 "versionType" => "otp"
               }
             ]

      # Since creation means the application's whole history too.
      # The explicit "0" places the boundary, so the attribute stands and the
      # pre-import era is not claimed unknown.
      assert derivation["channels"][app_channel.id] == %{
               "versions" => [
                 %{
                   "version" => "0",
                   "lessThan" => "9.1.0.1",
                   "status" => "affected",
                   "versionType" => "otp"
                 }
               ],
               "github_ranges" => [
                 %{"vulnerable_version_range" => "< 9.1.0.1", "patched_versions" => ["9.1.0.1"]}
               ],
               "default_status" => "unaffected",
               "pending" => [],
               "unreleased_intros" => [],
               "issues" => []
             }
    end
  end

  test "an unknown default publishes no sentinel row and drops the CPE lower bound", %{
    poc: poc,
    case: case_record
  } do
    otp_repo = "https://github.com/erlang/otp"

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "Erlang",
        product: "OTP",
        repo_url: otp_repo,
        default_status: :unknown
      })

    release_channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "software-id",
          namespace: "erlang.org",
          name: "otp",
          version_type: :otp
        },
        actor: poc
      )

    StubGitBackend.stub_tags(%{
      {otp_repo, @otp_root_commit} => ["OTP_R13B03", "OTP-26.0", "OTP-26.2.5.15"],
      {otp_repo, @fix_sha} => ["OTP-26.2.5.15"]
    })

    for attrs <- [
          %{event: :introduced, commit_sha: @otp_root_commit},
          %{event: :fixed, commit_sha: @fix_sha}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    channel = derivation["channels"][release_channel.id]

    assert channel["default_status"] == "unknown"

    # No sentinel row: the unlisted era is said by the default, not by a range.
    refute Enum.any?(channel["versions"], &(&1["status"] == "unknown"))

    # One fix needs no transition, so this falls to the flat form — where the
    # fix-carrying span has to be stated as an explicit unaffected range.
    assert [
             %{"version" => "26.0", "lessThan" => "26.2.5.15", "status" => "affected"},
             %{"version" => "26.2.5.15", "lessThan" => "*", "status" => "unaffected"}
           ] = channel["versions"]

    # CPE cannot say unknown, so the possibly-affected pre-import span folds
    # into the lowest match as a dropped lower bound.
    assert [%{"versionStartIncluding" => nil, "versionEndExcluding" => "26.2.5.15"}] =
             derivation["cpe_matches"]
  end

  test "an explicit R-series boundary is reported as unusable rather than dropped", %{
    poc: poc,
    case: case_record
  } do
    otp_repo = "https://github.com/erlang/otp"

    StubGitBackend.stub_tags(%{
      {otp_repo, @otp_root_commit} => ["OTP_R13B03", "OTP-26.0", "OTP-26.2.5.15"],
      {otp_repo, @fix_sha} => ["OTP-26.2.5.15"]
    })

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "Erlang",
        product: "OTP",
        repo_url: otp_repo
      })

    Cases.add_package_channel!(
      %{
        case_id: case_record.id,
        affected_package_id: package.id,
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp
      },
      actor: poc
    )

    for attrs <- [
          %{event: :introduced, commit_sha: @otp_root_commit, version: "R1A"},
          %{event: :fixed, commit_sha: @fix_sha}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert [issue] = derivation["issues"]
    assert issue =~ "R1A"
  end

  test "an OTP release candidate bounds nothing, as a tag or as an explicit version", %{
    poc: poc,
    case: case_record
  } do
    otp_repo = "https://github.com/erlang/otp"

    StubGitBackend.stub_tags(%{
      {otp_repo, @otp_root_commit} => ["OTP-27.0-rc1", "OTP-27.0", "OTP-27.1"],
      {otp_repo, @fix_sha} => ["OTP-27.1"]
    })

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "Erlang",
        product: "OTP",
        repo_url: otp_repo
      })

    release_channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "software-id",
          namespace: "erlang.org",
          name: "otp",
          version_type: :otp
        },
        actor: poc
      )

    for attrs <- [
          %{event: :introduced, commit_sha: @otp_root_commit, version: "27.0-rc1"},
          %{event: :fixed, commit_sha: @fix_sha}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    assert [%{"version" => "27.0", "lessThan" => "27.1", "status" => "affected"}] =
             derivation["channels"][release_channel.id]["versions"]

    assert [issue] = derivation["issues"]
    assert issue =~ "27.0-rc1"
  end

  test "pkg:otp channels of non-OTP repos derive semver ranges from the repo tags", %{
    poc: poc,
    case: case_record
  } do
    elixir_repo = "https://github.com/elixir-lang/elixir"

    # Elixir uses semver tags. intro predates every release; fix lands in v1.20.1.
    StubGitBackend.stub_tags(%{
      {elixir_repo, @intro_sha} => ["v1.5.0", "v1.6.0", "v1.20.1"],
      {elixir_repo, @fix_sha} => ["v1.20.1"]
    })

    package =
      Fixtures.add_affected_package(poc, case_record, %{
        vendor: "elixir-lang",
        product: "elixir",
        repo_url: elixir_repo
      })

    channel =
      Cases.add_package_channel!(
        %{
          case_id: case_record.id,
          affected_package_id: package.id,
          purl_type: "otp",
          name: "elixir",
          version_type: :semver
        },
        actor: poc
      )

    for attrs <- [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ] do
      Cases.add_version_event!(
        Map.merge(%{case_id: case_record.id, affected_package_id: package.id}, attrs),
        actor: poc
      )
    end

    package = Ash.load!(package, [:channels, :version_events], authorize?: false)
    assert {:ok, derivation} = Derivation.derive(package)

    # Elixir's applications version with Elixir itself: no otp_versions.table,
    # plain semver boundaries from the repository tags.
    assert derivation["channels"][channel.id]["versions"] == [
             %{
               "version" => "1.5.0",
               "lessThan" => "1.20.1",
               "status" => "affected",
               "versionType" => "semver"
             }
           ]

    # The repository channel stays a pure git-SHA range (no OTP release block).
    assert [git_block] = derivation["channels"][repository_channel(package).id]["versions"]
    assert git_block["versionType"] == "git"
    assert git_block["version"] == @intro_sha
    assert git_block["lessThan"] == @fix_sha
  end

  test "OCI channels repeat the range per tag flavor", %{poc: poc, case: case_record} do
    # intro predates every release; fix lands in v1.15.4 -> one range
    # [1.9.0-rc1, 1.15.4), repeated once per tag flavor.
    StubGitBackend.stub_tags(%{
      {@repo, @intro_sha} => ["v1.9.0-rc1", "v1.15.4"],
      {@repo, @fix_sha} => ["v1.15.4"]
    })

    {package, channels} =
      package_with_channels(
        poc,
        case_record,
        [
          {:oci,
           %{
             name: "acme_lib",
             qualifiers: %{"repository_url" => "ghcr.io/acme/acme_lib"},
             tag_prefix: "v",
             tag_suffixes: ["elixir", "erlang"]
           }}
        ],
        [
          %{event: :introduced, commit_sha: @intro_sha},
          %{event: :fixed, commit_sha: @fix_sha}
        ]
      )

    assert {:ok, derivation} = Derivation.derive(package)

    assert derivation["channels"][channels[:oci].id]["versions"] == [
             %{
               "version" => "v1.9.0-rc1-elixir",
               "lessThan" => "v1.15.4-elixir",
               "status" => "affected",
               "versionType" => "other"
             },
             %{
               "version" => "v1.9.0-rc1-erlang",
               "lessThan" => "v1.15.4-erlang",
               "status" => "affected",
               "versionType" => "other"
             }
           ]
  end
end
