# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.EmitTest do
  use Varsel.DataCase, async: true

  alias Varsel.Cases.AffectedPackage.Preset
  alias Varsel.Cases.Derivation.Emit
  alias Varsel.Cases.Derivation.OtpVersionsTable
  alias Varsel.Cases.PackageChannel
  alias Varsel.Test.GitHubApp

  defp range(from, until), do: %{from: from, until: until}

  describe "version_type/1" do
    test "the channel's own type wins over its purl type's default" do
      assert Emit.version_type(%PackageChannel{purl_type: "software-id", version_type: :otp}) ==
               :otp
    end

    test "falls back to the purl type's default" do
      assert Emit.version_type(%PackageChannel{purl_type: "hex"}) == :semver
      assert Emit.version_type(%PackageChannel{purl_type: "oci"}) == :other
      assert Emit.version_type(%PackageChannel{purl_type: "github"}) == :git
    end

    test "an unknown purl type versions in semver" do
      assert Emit.version_type(%PackageChannel{purl_type: "brand-new"}) == :semver
    end

    test "a service is always dated" do
      assert Emit.version_type(%PackageChannel{kind: :service, domain: "hex.pm"}) == :date
    end
  end

  describe "channel/3 semver" do
    test "each range is a separate bounded entry, prefix stripped" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}
      ranges = [range("v1.7.0", "v1.7.22"), range("v1.8.0", "v1.8.6")]

      assert Emit.channel(channel, ranges, []) == %{
               "versions" => [
                 %{
                   "version" => "1.7.0",
                   "lessThan" => "1.7.22",
                   "status" => "affected",
                   "versionType" => "semver"
                 },
                 %{
                   "version" => "1.8.0",
                   "lessThan" => "1.8.6",
                   "status" => "affected",
                   "versionType" => "semver"
                 }
               ],
               "issues" => []
             }
    end

    test "an unbounded range renders lessThan: *" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      assert %{"versions" => [%{"lessThan" => "*"}]} =
               Emit.channel(channel, [range("v1.0.0", :unbounded)], [])
    end

    test "an unknown purl type still derives semver ranges" do
      channel = %PackageChannel{purl_type: "cargo", name: "acme", tag_suffixes: []}

      assert %{"versions" => [%{"version" => "1.2.3", "versionType" => "semver"}]} =
               Emit.channel(channel, [range("v1.2.3", "v1.2.9")], [])
    end
  end

  describe "channel/3 tag decoration" do
    test "repeats each range per flavor" do
      channel = %PackageChannel{
        purl_type: "oci",
        name: "acme",
        tag_prefix: "v",
        tag_suffixes: ["elixir", "erlang"]
      }

      assert Emit.channel(channel, [range("v1.9.0-rc1", "v1.15.4")], []) == %{
               "versions" => [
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
               ],
               "issues" => []
             }
    end

    test "emits bare versions when no prefix is configured" do
      channel = %PackageChannel{purl_type: "oci", name: "acme", tag_prefix: "", tag_suffixes: []}

      assert Emit.channel(channel, [range("v1.2.3", "v1.2.9")], []) == %{
               "versions" => [
                 %{
                   "version" => "1.2.3",
                   "lessThan" => "1.2.9",
                   "status" => "affected",
                   "versionType" => "other"
                 }
               ],
               "issues" => []
             }
    end

    test "a - suffix is the bare flavor alongside real ones" do
      channel = %PackageChannel{
        purl_type: "oci",
        name: "acme",
        tag_prefix: "",
        tag_suffixes: ["-", "special"]
      }

      assert Emit.channel(channel, [range("v1.2.3", "v1.2.9")], []) == %{
               "versions" => [
                 %{
                   "version" => "1.2.3",
                   "lessThan" => "1.2.9",
                   "status" => "affected",
                   "versionType" => "other"
                 },
                 %{
                   "version" => "1.2.3-special",
                   "lessThan" => "1.2.9-special",
                   "status" => "affected",
                   "versionType" => "other"
                 }
               ],
               "issues" => []
             }
    end

    test "an unbounded range stays open per flavor" do
      channel = %PackageChannel{
        purl_type: "oci",
        name: "acme",
        tag_prefix: "v",
        tag_suffixes: ["-", "special"]
      }

      assert %{"versions" => versions} =
               Emit.channel(channel, [range("v1.2.3", :unbounded)], [])

      assert [
               %{"version" => "v1.2.3", "lessThan" => "*"},
               %{"version" => "v1.2.3-special", "lessThan" => "*"}
             ] = versions
    end

    test "applies to any purl type, not just oci" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_prefix: "v", tag_suffixes: []}

      assert %{"versions" => [%{"version" => "v1.2.3", "versionType" => "semver"}]} =
               Emit.channel(channel, [range("1.2.3", "1.2.9")], [])
    end
  end

  describe "channel/3 otp app translation" do
    setup do
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      Req.Test.stub(OtpVersionsTable, fn conn ->
        Plug.Conn.send_resp(conn, 200, """
        OTP-27.3.4.3 : ssh-5.2.3.4 stdlib-6.2.2.1 tftp-1.2.1 :
        OTP-27.0 : ssh-5.2 stdlib-6.0 tftp-1.2 :
        OTP-26.2.5.15 : ssh-5.1.4.12 stdlib-5.2.3.4 :
        OTP-26.0 : ssh-5.0 stdlib-5.0 :
        """)
      end)

      on_exit(&OtpVersionsTable.reset/0)
    end

    # `tftp` split out of `inets` and first ships in OTP-27.0, so a span opening
    # before it existed opens at its first version.
    test "a lower bound before the app existed falls forward to its first version" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "tftp",
        version_type: :otp,
        tag_suffixes: []
      }

      assert %{"versions" => [entry], "issues" => []} =
               Emit.channel(channel, [range("OTP-26.0", "OTP-27.3.4.3")], otp_application: "tftp")

      assert entry["version"] == "1.2"
      assert entry["lessThan"] == "1.2.1"
    end

    # The release carries no `tftp`, so it states nothing about it. Falling
    # forward here would name a version as the fix that never carried one.
    test "an upper bound in a release without the app is an issue, not a later version" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "tftp",
        version_type: :otp,
        tag_suffixes: []
      }

      assert Emit.channel(channel, [range("OTP-26.0", "OTP-26.2.5.15")], otp_application: "tftp") ==
               %{
                 "versions" => [],
                 "issues" => ["cannot resolve tftp's version for a range"]
               }
    end

    test "a bound that is not an OTP release is an issue" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "tftp",
        version_type: :otp,
        tag_suffixes: []
      }

      ranges = [range("v2.0.0-nervescloud-dashboard-demo-1", "v2.1.0")]

      assert Emit.channel(channel, ranges, otp_application: "tftp") == %{
               "versions" => [],
               "issues" => ["cannot resolve tftp's version for a range"]
             }
    end

    test "a fix transition in a release without the app is an issue too" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "tftp",
        version_type: :otp,
        tag_suffixes: []
      }

      boundaries = %{introduced: "26.0", fixed: ["26.2.5.15", "27.3.4.3"], open?: true}

      opts = [boundaries: boundaries, otp_application: "tftp"]

      assert Emit.channel(channel, [range("OTP-26.0", "OTP-26.2.5.15")], opts) ==
               %{"versions" => [], "issues" => ["cannot resolve tftp's version for a range"]}
    end

    test "translates each fix transition to the app's own version" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "ssh",
        version_type: :otp,
        tag_suffixes: []
      }

      boundaries = %{introduced: "26.0", fixed: ["26.2.5.15", "27.3.4.3"], open?: true}

      opts = [boundaries: boundaries, otp_application: "ssh"]

      assert %{"versions" => [entry], "issues" => []} =
               Emit.channel(channel, [range("OTP-26.0", "OTP-26.2.5.15")], opts)

      assert entry["version"] == "5.0"
      assert entry["lessThan"] == "*"

      assert entry["changes"] == [
               %{"at" => "5.1.4.12", "status" => "unaffected"},
               %{"at" => "5.2.3.4", "status" => "unaffected"}
             ]
    end

    test "translates each OTP release bound to the app's own version" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "ssh",
        version_type: :otp,
        tag_suffixes: []
      }

      ranges = [range("OTP-26.0", "OTP-26.2.5.15"), range("OTP-27.0", "OTP-27.3.4.3")]

      assert Emit.channel(channel, ranges, otp_application: "ssh") == %{
               "versions" => [
                 %{
                   "version" => "5.0",
                   "lessThan" => "5.1.4.12",
                   "status" => "affected",
                   "versionType" => "otp"
                 },
                 %{
                   "version" => "5.2",
                   "lessThan" => "5.2.3.4",
                   "status" => "affected",
                   "versionType" => "otp"
                 }
               ],
               "issues" => []
             }
    end

    test "an unbounded app range stays open" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "ssh",
        version_type: :otp,
        tag_suffixes: []
      }

      assert %{"versions" => [%{"version" => "5.0", "lessThan" => "*"}]} =
               Emit.channel(channel, [range("OTP-26.0", :unbounded)], otp_application: "ssh")
    end

    test "without an application the OTP release bounds stay as published" do
      channel = %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp,
        tag_suffixes: []
      }

      assert %{"versions" => [%{"version" => "26.0", "lessThan" => "26.2.5.15"}]} =
               Emit.channel(channel, [range("OTP-26.0", "OTP-26.2.5.15")], [])
    end
  end

  describe "channel/3 git" do
    @intro String.duplicate("a", 40)
    @fix1 String.duplicate("b", 40)
    @fix2 String.duplicate("c", 40)

    defp repo_channel do
      %PackageChannel{purl_type: "github", namespace: "acme", name: "acme", tag_suffixes: []}
    end

    test "single fix renders a bounded git-sha range" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1], default_status: :unknown]

      assert Emit.channel(repo_channel(), [], opts) == %{
               "versions" => [
                 %{
                   "version" => @intro,
                   "lessThan" => @fix1,
                   "status" => "affected",
                   "versionType" => "git"
                 },
                 %{
                   "version" => @fix1,
                   "lessThan" => "*",
                   "status" => "unaffected",
                   "versionType" => "git"
                 }
               ],
               "issues" => []
             }
    end

    # A consumer walking the commit graph reaches only the commits descending
    # from an intro it was given, so an intro left out takes its whole branch
    # with it.
    test "a change backported to several branches states every introducing commit" do
      second_intro = String.duplicate("d", 40)
      opts = [intro_shas: [@intro, second_intro], fix_shas: [@fix1], default_status: :unknown]

      assert %{"versions" => versions, "issues" => []} = Emit.channel(repo_channel(), [], opts)

      assert Enum.map(versions, & &1["version"]) == [@intro, second_intro, @fix1]
      assert Enum.map(versions, & &1["lessThan"]) == [@fix1, @fix1, "*"]
      assert Enum.map(versions, & &1["status"]) == ["affected", "affected", "unaffected"]
    end

    test "each introducing commit carries the whole fix chain" do
      second_intro = String.duplicate("d", 40)

      opts = [
        intro_shas: [@intro, second_intro],
        fix_shas: [@fix1, @fix2],
        default_status: :unknown
      ]

      assert %{"versions" => [first, second | fixed]} = Emit.channel(repo_channel(), [], opts)

      assert first["version"] == @intro
      assert second["version"] == second_intro

      for entry <- [first, second] do
        assert entry["lessThan"] == "*"
        assert Enum.map(entry["changes"], & &1["at"]) == [@fix1, @fix2]
      end

      assert Enum.map(fixed, & &1["version"]) == [@fix1, @fix2]
      assert Enum.all?(fixed, &(&1["status"] == "unaffected"))
    end

    # Shas are unorderable, so without this entry the fix falls through to
    # `defaultStatus`, which under `unknown` leaves it unstated.
    test "the fix states its own descendants unaffected" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1], default_status: :unknown]

      assert %{"versions" => versions} = Emit.channel(repo_channel(), [], opts)

      assert %{"version" => @fix1, "lessThan" => "*", "status" => "unaffected"} =
               Enum.find(versions, &(&1["status"] == "unaffected"))
    end

    test "an unaffected default already says it, so no entry is added" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1], default_status: :unaffected]

      assert %{"versions" => versions} = Emit.channel(repo_channel(), [], opts)

      assert Enum.map(versions, & &1["status"]) == ["affected"]
    end

    test "an affected default states only what it does not cover" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1], default_status: :affected]

      assert %{"versions" => versions} = Emit.channel(repo_channel(), [], opts)

      assert [%{"version" => @fix1, "lessThan" => "*", "status" => "unaffected"}] = versions
    end

    test "multiple fixes render a changes[] chain (SHAs aren't orderable)" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1, @fix2], default_status: :unknown]

      assert Emit.channel(repo_channel(), [], opts) == %{
               "versions" => [
                 %{
                   "version" => @intro,
                   "lessThan" => "*",
                   "status" => "affected",
                   "versionType" => "git",
                   "changes" => [
                     %{"at" => @fix1, "status" => "unaffected"},
                     %{"at" => @fix2, "status" => "unaffected"}
                   ]
                 },
                 %{
                   "version" => @fix1,
                   "lessThan" => "*",
                   "status" => "unaffected",
                   "versionType" => "git"
                 },
                 %{
                   "version" => @fix2,
                   "lessThan" => "*",
                   "status" => "unaffected",
                   "versionType" => "git"
                 }
               ],
               "issues" => []
             }
    end

    test "no fix leaves the range open" do
      opts = [intro_shas: [@intro], fix_shas: []]

      assert %{"versions" => [%{"version" => @intro, "lessThan" => "*"}]} =
               Emit.channel(repo_channel(), [], opts)
    end

    test "no introducing commit is an issue, not a range" do
      opts = [intro_shas: [], fix_shas: [@fix1]]

      assert %{"versions" => [], "issues" => [issue]} = Emit.channel(repo_channel(), [], opts)
      assert issue =~ "no commit SHA"
    end

    # Release versions belong to the registry channels; the repository entry
    # only ever says which commits are affected.
    test "commit SHAs only, whatever release ranges were derived" do
      opts = [intro_shas: [@intro], fix_shas: [@fix1]]

      assert %{"versions" => versions} =
               Emit.channel(repo_channel(), [range("OTP-26.0", "OTP-27.0")], opts)

      assert Enum.all?(versions, &(&1["versionType"] == "git"))
    end
  end

  describe "cpe_matches/2" do
    test "one non-overlapping match per range, bare bounds" do
      ranges = [range("v1.0.0", "v1.5.3"), range("v1.6.0", "v2.1.0")]

      assert Emit.cpe_matches(ranges) == [
               %{"versionStartIncluding" => "1.0.0", "versionEndExcluding" => "1.5.3"},
               %{"versionStartIncluding" => "1.6.0", "versionEndExcluding" => "2.1.0"}
             ]
    end

    test "an unbounded range has nil upper bound" do
      assert Emit.cpe_matches([range("v1.0.0", :unbounded)]) == [
               %{"versionStartIncluding" => "1.0.0", "versionEndExcluding" => nil}
             ]
    end

    # NVD writes OTP's lowest affected line as a bare {versionEndExcluding: ...}
    # (see CVE-2022-37026).
    test "an unknown default drops the lowest range's lower bound" do
      ranges = [range("OTP-26.0", "OTP-26.2.5.15"), range("OTP-27.0", "OTP-27.3.4.3")]

      assert Emit.cpe_matches(ranges, default_status: :unknown) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => "26.2.5.15"},
               %{"versionStartIncluding" => "27.0", "versionEndExcluding" => "27.3.4.3"}
             ]
    end

    test "an unaffected default keeps every lower bound" do
      ranges = [range("OTP-26.0", "OTP-26.2.5.15")]

      assert Emit.cpe_matches(ranges, default_status: :unaffected) == [
               %{"versionStartIncluding" => "26.0", "versionEndExcluding" => "26.2.5.15"}
             ]
    end
  end

  describe "github/3" do
    test "one range per affected span, its upper bound the patched version" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}
      ranges = [range("v1.0.0", "v1.5.3"), range("v1.6.0", "v2.1.0")]

      assert Emit.github(channel, ranges, []) == [
               %{
                 "vulnerable_version_range" => ">= 1.0.0, < 1.5.3",
                 "patched_versions" => ["1.5.3"]
               },
               %{
                 "vulnerable_version_range" => ">= 1.6.0, < 2.1.0",
                 "patched_versions" => ["2.1.0"]
               }
             ]
    end

    test "an unbounded span has no patched version" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      assert Emit.github(channel, [range("v1.0.0", :unbounded)], []) == [
               %{"vulnerable_version_range" => ">= 1.0.0", "patched_versions" => []}
             ]
    end

    test "an unknown default opens the lowest span below" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}
      ranges = [range("v1.0.0", "v1.5.3"), range("v1.6.0", "v2.1.0")]

      assert Emit.github(channel, ranges, default_status: :unknown) == [
               %{"vulnerable_version_range" => "< 1.5.3", "patched_versions" => ["1.5.3"]},
               %{
                 "vulnerable_version_range" => ">= 1.6.0, < 2.1.0",
                 "patched_versions" => ["2.1.0"]
               }
             ]
    end

    test "an affected default states the gaps between the fix-carrying spans" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      opts = [
        default_status: :affected,
        fixed_ranges: [%{from: "v1.2.0", until: "v2.0.0"}, %{from: "v3.0.0", until: :unbounded}]
      ]

      assert Emit.github(channel, [], opts) == [
               %{"vulnerable_version_range" => "< 1.2.0", "patched_versions" => ["1.2.0"]},
               %{
                 "vulnerable_version_range" => ">= 2.0.0, < 3.0.0",
                 "patched_versions" => ["3.0.0"]
               }
             ]

      assert Emit.github(channel, [], default_status: :affected, fixed_ranges: []) == [
               %{"vulnerable_version_range" => ">= 0", "patched_versions" => []}
             ]
    end

    test "tag decoration does not apply" do
      channel = %PackageChannel{
        purl_type: "oci",
        name: "gleam",
        version_type: :semver,
        tag_prefix: "v",
        tag_suffixes: ~w(erlang node)
      }

      assert Emit.github(channel, [range("v1.0.0", "v1.1.0")], []) == [
               %{
                 "vulnerable_version_range" => ">= 1.0.0, < 1.1.0",
                 "patched_versions" => ["1.1.0"]
               }
             ]
    end

    test "several OTP maintenance lines collapse into one open range listing every fix" do
      channel = %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp
      }

      ranges = [range("OTP-26.0", "OTP-26.2.5.15"), range("OTP-27.0", "OTP-27.3.4.3")]

      assert Emit.github(channel, ranges, []) == [
               %{
                 "vulnerable_version_range" => ">= 26.0",
                 "patched_versions" => ["26.2.5.15", "27.3.4.3"]
               }
             ]

      assert Emit.github(channel, ranges, default_status: :unknown) == [
               %{
                 "vulnerable_version_range" => ">= 0",
                 "patched_versions" => ["26.2.5.15", "27.3.4.3"]
               }
             ]
    end

    test "a single OTP line stays bounded" do
      channel = %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp
      }

      assert Emit.github(channel, [range("OTP-26.0", "OTP-26.2.5.15")], []) == [
               %{
                 "vulnerable_version_range" => ">= 26.0, < 26.2.5.15",
                 "patched_versions" => ["26.2.5.15"]
               }
             ]
    end

    test "commit ranges have no GitHub form" do
      channel = %PackageChannel{purl_type: "github", namespace: "acme", name: "acme"}

      assert Emit.github(channel, [range("v1.0.0", "v1.5.3")], intro_shas: ["a"], fix_shas: ["b"]) ==
               []
    end
  end

  describe "github/3 otp app translation" do
    setup do
      GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

      Req.Test.stub(OtpVersionsTable, fn conn ->
        Plug.Conn.send_resp(conn, 200, """
        OTP-27.3.4.3 : ssh-5.2.3.4 stdlib-6.2.2.1 tftp-1.2.1 :
        OTP-27.0 : ssh-5.2 stdlib-6.0 tftp-1.2 :
        OTP-26.2.5.15 : ssh-5.1.4.12 stdlib-5.2.3.4 :
        OTP-26.0 : ssh-5.0 stdlib-5.0 :
        """)
      end)

      on_exit(&OtpVersionsTable.reset/0)
    end

    test "speaks the application's own versions" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "ssh",
        version_type: :otp,
        tag_suffixes: []
      }

      ranges = [range("OTP-26.0", "OTP-26.2.5.15"), range("OTP-27.0", "OTP-27.3.4.3")]

      assert Emit.github(channel, ranges, otp_application: "ssh") == [
               %{
                 "vulnerable_version_range" => ">= 5.0",
                 "patched_versions" => ["5.1.4.12", "5.2.3.4"]
               }
             ]
    end

    test "a bound the application cannot express leaves no ranges" do
      channel = %PackageChannel{
        purl_type: "otp",
        name: "tftp",
        version_type: :otp,
        tag_suffixes: []
      }

      assert Emit.github(channel, [range("OTP-26.0", "OTP-26.2.5.15")], otp_application: "tftp") ==
               []
    end
  end

  test "github_from_versions/1 spells hand-asserted bounds" do
    versions = [
      %{
        "version" => "2024-01-01",
        "lessThan" => "2024-02-01",
        "status" => "affected",
        "versionType" => "date"
      },
      %{"version" => "1.0", "lessThan" => "*", "status" => "affected", "versionType" => "semver"}
    ]

    assert Emit.github_from_versions(versions) == [
             %{
               "vulnerable_version_range" => ">= 2024-01-01, < 2024-02-01",
               "patched_versions" => ["2024-02-01"]
             },
             %{"vulnerable_version_range" => ">= 1.0", "patched_versions" => []}
           ]
  end

  test "github_from_versions/1 leaves commit bounds out" do
    versions = [
      %{
        "version" => "0123456789abcdef0123456789abcdef01234567",
        "lessThan" => "fedcba9876543210fedcba9876543210fedcba98",
        "status" => "affected",
        "versionType" => "git"
      },
      %{
        "version" => "1.0",
        "lessThan" => "1.1",
        "status" => "affected",
        "versionType" => "semver"
      }
    ]

    assert Emit.github_from_versions(versions) == [
             %{"vulnerable_version_range" => ">= 1.0, < 1.1", "patched_versions" => ["1.1"]}
           ]
  end

  describe "OTP status-change form" do
    defp otp_channel do
      %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp,
        tag_suffixes: []
      }
    end

    test "several fixes become one open entry with a transition each" do
      boundaries = %{introduced: "27.0", fixed: ["27.3.4.15", "28.5.0.4"], open?: true}

      assert %{"versions" => [entry]} =
               Emit.channel(otp_channel(), [], boundaries: boundaries)

      assert entry == %{
               "version" => "27.0",
               "lessThan" => "*",
               "status" => "affected",
               "versionType" => "otp",
               "changes" => [
                 %{"at" => "27.3.4.15", "status" => "unaffected"},
                 %{"at" => "28.5.0.4", "status" => "unaffected"}
               ]
             }
    end

    # `lessThan` says the same span. The open form would additionally claim every
    # version above the bound, and a fix on a maintenance branch cannot close a
    # line that does not exist yet.
    test "a single fix stays a bounded range" do
      boundaries = %{introduced: "26.0", fixed: ["26.2.5.15"], open?: true}
      ranges = [range("OTP-26.0", "OTP-26.2.5.15")]

      assert %{"versions" => [entry]} =
               Emit.channel(otp_channel(), ranges, boundaries: boundaries)

      assert entry == %{
               "version" => "26.0",
               "lessThan" => "26.2.5.15",
               "status" => "affected",
               "versionType" => "otp"
             }
    end

    # An open entry claims everything above its lower bound, so it may only be
    # used when the fixes actually account for that.
    test "boundaries that would overclaim stay bounded ranges" do
      boundaries = %{introduced: "27.0", fixed: ["27.3.4.15", "28.5.0.4"], open?: false}
      ranges = [range("OTP-27.0", "OTP-27.3.4.15")]

      assert %{"versions" => [entry]} =
               Emit.channel(otp_channel(), ranges, boundaries: boundaries)

      refute Map.has_key?(entry, "changes")
      assert entry["lessThan"] == "27.3.4.15"
    end
  end

  describe "an unknown default status" do
    # Containment alone — "this release never held the introducing commit" — is
    # the proof an unknown default declines to make, so the releases whose
    # safety rests on the patch are stated explicitly.
    test "appends the fix-carrying spans as unaffected ranges on a flat scheme" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      opts = [
        default_status: :unknown,
        fixed_ranges: [%{from: "v1.5.3", until: :unbounded}]
      ]

      assert %{"versions" => [affected, unaffected]} =
               Emit.channel(channel, [range("v1.0.0", "v1.5.3")], opts)

      assert affected == %{
               "version" => "1.0.0",
               "lessThan" => "1.5.3",
               "status" => "affected",
               "versionType" => "semver"
             }

      assert unaffected == %{
               "version" => "1.5.3",
               "lessThan" => "*",
               "status" => "unaffected",
               "versionType" => "semver"
             }
    end

    test "an unaffected default publishes the affected ranges alone" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      opts = [
        default_status: :unaffected,
        fixed_ranges: [%{from: "v1.5.3", until: :unbounded}]
      ]

      assert %{"versions" => [affected]} =
               Emit.channel(channel, [range("v1.0.0", "v1.5.3")], opts)

      assert affected["status"] == "affected"
    end

    # A transition carries its own status, so the status-change form already
    # states every fix-carrying span and adding ranges would say it twice.
    test "the status-change form states its fixes through transitions alone" do
      channel = %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp,
        tag_suffixes: []
      }

      opts = [
        default_status: :unknown,
        boundaries: %{introduced: "17.0", fixed: ["27.3.4.15", "28.5.0.4"], open?: true},
        fixed_ranges: [%{from: "OTP-27.3.4.15", until: :unbounded}]
      ]

      assert %{"versions" => [entry]} =
               Emit.channel(channel, [range("OTP-17.0", "OTP-27.3.4.15")], opts)

      assert entry["status"] == "affected"
      assert Enum.map(entry["changes"], & &1["at"]) == ["27.3.4.15", "28.5.0.4"]
    end
  end

  describe "an affected default status" do
    test "publishes the fix-carrying spans and nothing else" do
      channel = %PackageChannel{purl_type: "hex", name: "acme", tag_suffixes: []}

      opts = [
        default_status: :affected,
        fixed_ranges: [%{from: "v1.5.3", until: :unbounded}]
      ]

      assert %{"versions" => [entry], "issues" => []} =
               Emit.channel(channel, [range("v1.0.0", "v1.5.3")], opts)

      assert entry == %{
               "version" => "1.5.3",
               "lessThan" => "*",
               "status" => "unaffected",
               "versionType" => "semver"
             }
    end

    # Everything below the introducing release is affected too, so the entry has
    # no lower bound to find.
    test "the status-change form opens at the zero bound" do
      channel = %PackageChannel{
        purl_type: "software-id",
        namespace: "erlang.org",
        name: "otp",
        version_type: :otp,
        tag_suffixes: []
      }

      opts = [
        default_status: :affected,
        boundaries: %{introduced: "27.0", fixed: ["27.3.4.15", "28.5.0.4"], open?: true},
        fixed_ranges: [%{from: "OTP-27.3.4.15", until: :unbounded}]
      ]

      assert %{"versions" => [entry]} =
               Emit.channel(channel, [range("OTP-27.0", "OTP-27.3.4.15")], opts)

      assert entry["version"] == "0"
      assert entry["lessThan"] == "*"
      assert entry["status"] == "affected"
      assert Enum.map(entry["changes"], & &1["at"]) == ["27.3.4.15", "28.5.0.4"]
    end
  end

  describe "git_cpe_matches/1" do
    @intro String.duplicate("1", 40)
    @fix String.duplicate("2", 40)
    @backport String.duplicate("3", 40)

    test "one match per introducing commit, bounded by its closing fix" do
      opts = [
        intro_shas: [@intro],
        fix_shas: [@fix],
        descendants: %{@intro => [@fix], @fix => []}
      ]

      assert Emit.git_cpe_matches(opts) == [
               %{"versionStartIncluding" => @intro, "versionEndExcluding" => @fix}
             ]
    end

    test "several closing fixes leave the match open" do
      opts = [
        intro_shas: [@intro],
        fix_shas: [@fix, @backport],
        descendants: %{@intro => [@fix, @backport], @fix => [], @backport => []}
      ]

      assert Emit.git_cpe_matches(opts) == [
               %{"versionStartIncluding" => @intro, "versionEndExcluding" => nil}
             ]
    end

    test "an affected default matches everything" do
      opts = [default_status: :affected, intro_shas: [@intro], fix_shas: [@fix], descendants: %{}]

      assert Emit.git_cpe_matches(opts) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => nil}
             ]
    end
  end

  describe "cpe_matches/2 under an affected default" do
    # CPE has one status, so everything not proven safe is matched.
    test "matches the gap below the only fix" do
      opts = [default_status: :affected, fixed_ranges: [%{from: "v1.5.3", until: :unbounded}]]

      assert Emit.cpe_matches([], opts) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => "1.5.3"}
             ]
    end

    test "matches each gap between fix-carrying spans" do
      opts = [
        default_status: :affected,
        fixed_ranges: [%{from: "v1.2.0", until: "v2.0.0"}, %{from: "v3.0.0", until: :unbounded}]
      ]

      assert Emit.cpe_matches([], opts) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => "1.2.0"},
               %{"versionStartIncluding" => "2.0.0", "versionEndExcluding" => "3.0.0"}
             ]
    end

    # A bounded last span leaves everything above it affected again.
    test "matches above a bounded last span" do
      opts = [default_status: :affected, fixed_ranges: [%{from: "v1.2.0", until: "v2.0.0"}]]

      assert Emit.cpe_matches([], opts) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => "1.2.0"},
               %{"versionStartIncluding" => "2.0.0", "versionEndExcluding" => nil}
             ]
    end

    test "matches everything when no fix is known" do
      opts = [default_status: :affected, fixed_ranges: []]

      assert Emit.cpe_matches([], opts) == [
               %{"versionStartIncluding" => nil, "versionEndExcluding" => nil}
             ]
    end
  end

  describe "the erlang/otp root commit" do
    @root "84adefa331c4159d432d22840663c38f155cd4c1"

    test "otp_root_commit?/1 recognises the root import commit" do
      assert Preset.otp_root_commit?(@root)
      refute Preset.otp_root_commit?(String.duplicate("a", 40))
    end
  end
end
