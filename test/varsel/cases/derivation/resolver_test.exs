# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule Varsel.Cases.Derivation.ResolverTest do
  use Varsel.DataCase, async: true

  alias Varsel.Cases.AffectedPackage
  alias Varsel.Cases.Derivation.OtpVersionsTable
  alias Varsel.Cases.Derivation.Resolver
  alias Varsel.Cases.PackageChannel
  alias Varsel.Test.GitHubApp

  @resolvers [Resolver.GitCommits, Resolver.OtpApplication, Resolver.RepoTags]

  setup do
    GitHubApp.seed_installation(%{id: 1, account: "erlef-cna"}, token: "ghs_erlef_cna")

    Req.Test.stub(OtpVersionsTable, fn conn ->
      Plug.Conn.send_resp(conn, 200, """
      OTP-27.3.4.3 : ssh-5.2.3.4 stdlib-6.2.2.1 :
      OTP-27.0 : ssh-5.2 stdlib-6.0 :
      OTP-26.2.5.15 : ssh-5.1.4.12 stdlib-5.2.3.4 :
      OTP-26.0 : ssh-5.0 stdlib-5.0 :
      """)
    end)

    on_exit(&OtpVersionsTable.reset/0)
  end

  defp channel(attrs) do
    struct!(
      PackageChannel,
      Map.merge(%{id: Ecto.UUID.generate(), kind: :package, tag_suffixes: []}, attrs)
    )
  end

  defp release_channel(attrs \\ %{}) do
    channel(
      Map.merge(
        %{purl_type: "software-id", namespace: "erlang.org", name: "otp", version_type: :otp},
        attrs
      )
    )
  end

  defp app_channel(name), do: channel(%{purl_type: "otp", name: name, version_type: :otp})

  defp basis(ranges) do
    %{
      ranges: ranges,
      fixed_ranges: [],
      boundaries: %{introduced: nil, fixed: [], open?: false},
      default_status: :unaffected,
      pending: [],
      unreleased_intros: [],
      intro_shas: [],
      fix_shas: [],
      descendants: %{},
      call_outs: [],
      issues: []
    }
  end

  # A package without a repository channel, whose repository basis comes from
  # the package-wide events.
  defp state(channels, repository, resolved \\ %{}) do
    %{
      package: %AffectedPackage{channels: channels},
      events: [],
      repository_channel: nil,
      repository: repository,
      resolved: resolved
    }
  end

  defp versions(resolved, channel), do: resolved[channel.id].result["versions"]

  test "an OTP application translates the release channel's ranges, whatever the channel order" do
    release = release_channel()
    ssh = app_channel("ssh")
    channels = [ssh, release]

    resolved =
      Resolver.run(
        channels,
        @resolvers,
        state(channels, basis([%{from: "OTP-26.0", until: "OTP-26.2.5.15"}]))
      )

    assert [%{"version" => "26.0", "lessThan" => "26.2.5.15"}] = versions(resolved, release)
    assert [%{"version" => "5.0", "lessThan" => "5.1.4.12"}] = versions(resolved, ssh)
  end

  # Hand-entered release versions are a resolved release channel like any other.
  test "an OTP application translates a release channel resolved before the loop" do
    release = release_channel()
    ssh = app_channel("ssh")
    channels = [release, ssh]
    override = %{result: %{}, basis: basis([%{from: "27.0", until: "27.3.4.3"}])}

    resolved =
      Resolver.run(channels, @resolvers, state(channels, basis([]), %{release.id => override}))

    assert resolved[release.id] == override
    assert [%{"version" => "5.2", "lessThan" => "5.2.3.4"}] = versions(resolved, ssh)
  end

  # otp_versions.table lists erlang/otp's releases. An application published
  # anywhere else has its own versions, which the table does not hold.
  test "an OTP application without the release channel keeps the repository's bounds" do
    app = app_channel("nerves_hub")

    resolved =
      Resolver.run(
        [app],
        @resolvers,
        state([app], basis([%{from: "v2.0.0-nervescloud-dashboard-demo-1", until: "v2.1.0"}]))
      )

    assert [%{"version" => "2.0.0-nervescloud-dashboard-demo-1", "lessThan" => "2.1.0"}] =
             versions(resolved, app)
  end

  # Elixir's applications version with Elixir, not with OTP.
  test "a semver OTP application keeps the repository's bounds" do
    release = release_channel()
    elixir = channel(%{purl_type: "otp", name: "elixir", version_type: :semver})
    channels = [release, elixir]

    resolved =
      Resolver.run(
        channels,
        @resolvers,
        state(channels, basis([%{from: "v1.5.0", until: "v1.20.1"}]))
      )

    assert [%{"version" => "1.5.0", "versionType" => "semver"}] = versions(resolved, elixir)
  end

  test "an OTP application waits on a release channel with no versions to translate" do
    release = release_channel(%{version_type: :git})
    ssh = app_channel("ssh")
    channels = [release, ssh]

    resolved = Resolver.run(channels, @resolvers, state(channels, basis([])))

    assert resolved[ssh.id].result["issues"] == [
             "the channel these versions derive from has no versions"
           ]
  end

  test "a service channel without channel-scoped events is an issue" do
    service = channel(%{kind: :service, purl_type: "generic", name: "api"})

    resolved = Resolver.run([service], @resolvers, state([service], basis([])))

    assert resolved[service.id].result["issues"] == [
             "service channels need channel-scoped version events"
           ]
  end
end
