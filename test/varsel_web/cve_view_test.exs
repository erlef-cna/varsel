# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.CveViewTest do
  use ExUnit.Case, async: true

  import Phoenix.LiveViewTest, only: [render_component: 2]

  alias VarselWeb.CveView

  describe "package_link/1" do
    test "maps hex, npm, github and oci purls to registry URLs" do
      assert CveView.package_link("pkg:hex/ash") == {"pkg:hex/ash", "https://hex.pm/packages/ash"}

      assert CveView.package_link("pkg:npm/%40scope/pkg") ==
               {"pkg:npm/%40scope/pkg", "https://www.npmjs.com/package/@scope/pkg"}

      assert CveView.package_link("pkg:github/ash-project/ash") ==
               {"pkg:github/ash-project/ash", "https://github.com/ash-project/ash"}

      assert CveView.package_link("pkg:oci/gleam?repository_url=ghcr.io%2Fgleam-lang%2Fgleam") ==
               {"pkg:oci/gleam", "https://github.com/-/gleam-lang/packages/container/package/gleam"}
    end

    test "strips purl qualifiers" do
      assert CveView.package_link("pkg:hex/ash?repository_url=https://repo.hex.pm") ==
               {"pkg:hex/ash", "https://hex.pm/packages/ash"}
    end
  end

  describe "version_link/3" do
    test "special-cases wildcard and initial versions" do
      assert CveView.version_link("*", "semver", %{}) == {"no fix available", nil}
      assert CveView.version_link("0", "semver", %{}) == {"initial", nil}
    end

    test "links hex semver versions to hex.pm" do
      assert CveView.version_link("1.2.3", "semver", %{"packageURL" => "pkg:hex/ash"}) ==
               {"1.2.3", "https://hex.pm/packages/ash/1.2.3"}
    end

    test "links git versions to a github tree, truncating the sha label" do
      sha = "07b8f441ca711f9812fad9e9115bab3c3aa92f79"

      assert {"07b8f441ca", url} =
               CveView.version_link(sha, "git", %{"repo" => "https://github.com/erlang/otp"})

      assert url == "https://github.com/erlang/otp/tree/#{sha}"
    end

    test "links otp versions to the erlang.org patch page" do
      assert CveView.version_link("28.0.1", "otp", %{"packageName" => "erlang/otp"}) ==
               {"28.0.1", "https://www.erlang.org/patches/otp-28.0.1"}
    end

    test "links an oci image version on ghcr.io to its GitHub package page" do
      entry = %{"packageURL" => "pkg:oci/gleam?repository_url=ghcr.io%2Fgleam-lang%2Fgleam"}

      assert CveView.version_link("v1.0.0", "custom", entry) ==
               {"v1.0.0", "https://github.com/-/gleam-lang/packages/container/package/gleam"}
    end
  end

  describe "best_cvss/1 and severity" do
    test "prefers v4.0 over v3.1" do
      cna = %{
        "metrics" => [
          %{"cvssV3_1" => %{"baseScore" => 5.0}},
          %{
            "cvssV4_0" => %{
              "baseScore" => 7.1,
              "baseSeverity" => "HIGH",
              "vectorString" => "CVSS:4.0/AV:N"
            }
          }
        ]
      }

      cvss = CveView.best_cvss(cna)
      assert cvss["version"] == "4.0"
      assert cvss["baseScore"] == 7.1

      assert CveView.cvss_calculator_url(cvss) ==
               "https://www.first.org/cvss/calculator/4.0#CVSS:4.0/AV:N"
    end

    test "returns nil when there are no metrics" do
      assert CveView.best_cvss(%{}) == nil
    end

    test "prefers the GENERAL scenario, and a metric without scenarios is GENERAL" do
      rce = %{
        "scenarios" => [%{"lang" => "en", "value" => "RCE"}],
        "cvssV4_0" => %{"baseScore" => 9.3, "vectorString" => "CVSS:4.0/AV:N/rce"}
      }

      general = %{
        "scenarios" => [%{"lang" => "en", "value" => "GENERAL"}],
        "cvssV4_0" => %{"baseScore" => 8.7, "vectorString" => "CVSS:4.0/AV:N/dos"}
      }

      bare = Map.delete(general, "scenarios")

      assert %{"baseScore" => 8.7} = CveView.best_cvss(%{"metrics" => [rce, general]})
      assert %{"baseScore" => 8.7} = CveView.best_cvss(%{"metrics" => [rce, bare]})

      assert [%{scenario: "RCE", cvss: %{"baseScore" => 9.3, "version" => "4.0"}}] =
               CveView.scenario_cvss(%{"metrics" => [rce, general]})

      assert CveView.scenario_cvss(%{"metrics" => [bare]}) == []
    end
  end

  describe "prose/1" do
    test "returns nil without an English entry" do
      assert CveView.prose(nil) == nil
      assert CveView.prose([]) == nil
      assert CveView.prose([%{"lang" => "de", "value" => "hallo"}]) == nil
    end

    test "renders the entry's own markdown when there is no supporting media" do
      assert render([%{"lang" => "en", "value" => "the *value*"}]) =~ "<em>value</em>"
    end

    test "prefers markdown, then html, then plain text" do
      markdown = %{"type" => "text/markdown", "value" => "*markdown*"}
      html = %{"type" => "text/html", "value" => "<em>html</em>"}
      plain = %{"type" => "text/plain", "value" => "*plain*"}

      assert render(entry([plain, html, markdown])) =~ "<em>markdown</em>"
      assert render(entry([plain, html])) =~ "<em>html</em>"
      assert render(entry([plain])) =~ "<em>plain</em>"
    end

    test "ignores media types it cannot render" do
      assert render(entry([%{"type" => "image/png", "value" => "iVBOR"}])) =~ "<em>value</em>"
    end

    test "sanitizes html media" do
      media = %{"type" => "text/html", "value" => ~s|<img src=x onerror="alert(1)">ok|}
      out = render(entry([media]))

      refute out =~ "onerror"
      assert out =~ "ok"
    end

    test "sanitizes html smuggled through markdown media" do
      media = %{"type" => "text/markdown", "value" => ~s|<img src=x onerror="alert(1)">ok|}
      refute render(entry([media])) =~ "onerror"
    end

    test "drops the classes and styles an author put on html, markdown and plain prose" do
      overlay =
        ~S|<div class="fixed inset-0 z-50" style="top:0">overlay <span class="fixed" style="top:0">s</span></div>|

      for prose <- [
            entry([%{"type" => "text/html", "value" => overlay}]),
            entry([%{"type" => "text/markdown", "value" => overlay}]),
            entry([%{"type" => "text/plain", "value" => overlay}]),
            [%{"lang" => "en", "value" => overlay}]
          ] do
        nodes = prose |> render() |> LazyHTML.from_fragment() |> LazyHTML.query("div, span")

        assert LazyHTML.text(nodes) =~ "overlay"
        assert LazyHTML.attribute(nodes, "style") == []
        assert Enum.reject(LazyHTML.attribute(nodes, "class"), &(&1 == "")) == []
      end
    end

    test "highlights fenced code blocks in markdown media, with a copy button app.js binds" do
      media = %{"type" => "text/markdown", "value" => "```elixir\ndef f, do: 1\n```"}

      codebox =
        [media]
        |> entry()
        |> render()
        |> LazyHTML.from_fragment()
        |> LazyHTML.query(".codebox")

      assert LazyHTML.attribute(LazyHTML.query(codebox, "pre"), "class") == ["lumis"]
      assert LazyHTML.text(LazyHTML.query(codebox, ".l-keyword-function")) == "def"
      assert LazyHTML.attribute(LazyHTML.query(codebox, "button"), "data-clipcode") == [""]
    end

    test "decodes base64 media" do
      media = %{
        "type" => "text/markdown",
        "base64" => true,
        "value" => Base.encode64("*encoded*")
      }

      assert render(entry([media])) =~ "<em>encoded</em>"
    end

    test "falls through when base64 media cannot be decoded" do
      media = %{"type" => "text/markdown", "base64" => true, "value" => "not base64!"}
      assert render(entry([media])) =~ "<em>value</em>"
    end
  end

  describe "tag helpers" do
    test "humanizes and classifies tags and credits" do
      assert CveView.humanize_tag("unsupported-when-assigned") == "Unsupported when assigned"
      assert CveView.cna_tag_class("disputed") == "badge-warning"
      assert CveView.humanize_credit("remediation_developer") == "Remediation developer"
    end
  end

  describe "credit_roles/1" do
    test "collapses a person credited under several roles into one entry" do
      credits = [
        %{"value" => "John Downey", "type" => "finder"},
        %{"value" => "Louis Pilfold", "type" => "remediation_reviewer"},
        %{"value" => "John Downey", "type" => "remediation_developer"}
      ]

      assert CveView.credit_roles(credits) == [
               {"John Downey", ["finder", "remediation_developer"]},
               {"Louis Pilfold", ["remediation_reviewer"]}
             ]
    end

    test "deduplicates a role repeated for the same person" do
      credits = [
        %{"value" => "John Downey", "type" => "finder"},
        %{"value" => "John Downey", "type" => "finder"}
      ]

      assert CveView.credit_roles(credits) == [{"John Downey", ["finder"]}]
    end

    test "keeps a person whose credit carries no type" do
      assert CveView.credit_roles([%{"value" => "Anonymous"}]) == [{"Anonymous", []}]
    end

    test "orders people by first appearance" do
      credits = [
        %{"value" => "Zoe", "type" => "finder"},
        %{"value" => "Adam", "type" => "finder"}
      ]

      assert Enum.map(CveView.credit_roles(credits), &elem(&1, 0)) == ["Zoe", "Adam"]
    end
  end

  describe "cwe / capec urls" do
    test "builds mitre definition urls" do
      assert CveView.cwe_url("CWE-22") == "https://cwe.mitre.org/data/definitions/22.html"
      assert CveView.capec_url("CAPEC-180") == "https://capec.mitre.org/data/definitions/180.html"
    end
  end

  describe "cwe_id_number/1 and capec_id_number/1" do
    test "parses the numeric id for catalog map lookups" do
      assert CveView.cwe_id_number("CWE-444") == 444
      assert CveView.capec_id_number("CAPEC-33") == 33
    end
  end

  describe "cwe_descriptions/1" do
    test "enumerates every English CWE problemType description, not just the first" do
      cna = %{
        "problemTypes" => [
          %{"descriptions" => [%{"lang" => "en", "type" => "CWE", "cweId" => "CWE-1"}]},
          %{"descriptions" => [%{"lang" => "en", "type" => "CWE", "cweId" => "CWE-2"}]}
        ]
      }

      assert Enum.map(CveView.cwe_descriptions(cna), & &1["cweId"]) == ["CWE-1", "CWE-2"]
      assert CveView.cwe_description(cna)["cweId"] == "CWE-1"
    end
  end

  describe "fix_boundary/1" do
    test "returns a concrete lessThan" do
      assert CveView.fix_boundary(%{"lessThan" => "1.4.0"}) == "1.4.0"
    end

    test "returns nil for a fully open range" do
      assert CveView.fix_boundary(%{"lessThan" => "*"}) == nil
    end

    test "walks changes[] for the lowest unaffected boundary within an open range" do
      version = %{
        "versionType" => "semver",
        "lessThan" => "*",
        "changes" => [
          %{"at" => "1.4.9", "status" => "unaffected"},
          %{"at" => "1.5.8", "status" => "unaffected"}
        ]
      }

      assert CveView.fix_boundary(version) == "1.4.9"
    end

    test "picks the lowest boundary by PARSED version, not array order (semver)" do
      version = %{
        "versionType" => "semver",
        "lessThan" => "*",
        "changes" => [
          %{"at" => "3.5.39", "status" => "unaffected"},
          %{"at" => "1.5.8", "status" => "unaffected"},
          %{"at" => "2.0.0", "status" => "unaffected"}
        ]
      }

      assert CveView.fix_boundary(version) == "1.5.8"
    end

    test "picks the lowest OTP release tag by parsed version, deliberately shuffled — CVE-2098-0002 shape" do
      version = %{
        "versionType" => "otp",
        "lessThan" => "*",
        "changes" => [
          %{"at" => "28.0.3", "status" => "unaffected"},
          %{"at" => "27.3.4.3", "status" => "unaffected"},
          %{"at" => "26.2.5.15", "status" => "unaffected"}
        ]
      }

      assert CveView.fix_boundary(version) == "26.2.5.15"
    end

    test "ignores affected-status changes when ranking the fix boundary" do
      version = %{
        "versionType" => "semver",
        "lessThan" => "*",
        "changes" => [
          %{"at" => "1.0.0", "status" => "affected"},
          %{"at" => "2.5.0", "status" => "unaffected"},
          %{"at" => "1.9.0", "status" => "unaffected"}
        ]
      }

      assert CveView.fix_boundary(version) == "1.9.0"
    end

    test "falls back to array order when boundaries don't parse (e.g. git shas)" do
      version = %{
        "versionType" => "git",
        "lessThan" => "*",
        "changes" => [
          %{"at" => "5f9af63eec4657a37663828d206517828cb9f288", "status" => "unaffected"},
          %{"at" => "d49efa2d4fa9e6f7ee658719cd76ffe7a33c2401", "status" => "unaffected"}
        ]
      }

      assert CveView.fix_boundary(version) == "5f9af63eec4657a37663828d206517828cb9f288"
    end
  end

  describe "branch_label/2" do
    test "semver-like versions render an X.Y series label from the fix boundary" do
      assert CveView.branch_label("1.5.8", "semver") == "1.5 series"
      assert CveView.branch_label("1.4.11", nil) == "1.4 series"
    end

    test "otp versionType renders a maint-N label, with or without the OTP- prefix" do
      assert CveView.branch_label("OTP-26.2.5.6", "otp") == "maint-26"
      assert CveView.branch_label("27.3.4", "otp") == "maint-27"
    end

    test "nil fix boundary yields no label" do
      assert CveView.branch_label(nil, "semver") == nil
    end
  end

  describe "reference/1" do
    defp body(attrs), do: render_component(&CveView.reference/1, attrs)

    test "a GitHub commit URL renders as repo plus short sha" do
      html =
        body(url: "https://github.com/erlef/varsel/commit/0123456789abcdef0123456789abcdef01234567")

      assert html =~ "github.com/erlef/varsel"
      assert html =~ "0123456"
      # The identifier forms hide the raw URL in the text, keeping it as a title.
      refute html =~ ">https://github.com/erlef/varsel/commit"
      assert html =~ ~s(title="https://github.com/erlef/varsel/commit/)
    end

    test "a GHSA advisory URL renders as repo plus advisory id" do
      html =
        body(url: "https://github.com/gleam-lang/gleam/security/advisories/GHSA-4vvc-458m-r82g")

      assert html =~ "github.com/gleam-lang/gleam"
      assert html =~ "GHSA-4vvc-458m-r82g"
    end

    test "an OSV vulnerability URL renders as its id" do
      html = body(url: "https://osv.dev/vulnerability/EEF-CVE-2026-9012")

      assert html =~ "osv.dev"
      assert html =~ "EEF-CVE-2026-9012"
    end

    test "a GitHub URL that is neither a commit nor an advisory stays a plain link" do
      for url <- [
            "https://github.com/erlef/varsel/security/advisories",
            "https://github.com/erlef/varsel/issues/1",
            "https://osv.dev/list"
          ] do
        html = body(url: url)

        assert html =~ url
        # A bare link reads as its own URL, so it needs no tooltip repeating it.
        refute html =~ "title="
      end
    end

    test "a name overrides whatever the URL would have rendered as" do
      html =
        body(
          url: "https://osv.dev/vulnerability/EEF-CVE-2026-9012",
          name: "Upstream notes"
        )

      assert html =~ "Upstream notes"
      # The host stays visible behind the name, so a reader knows where the
      # link leads before following it.
      assert html =~ "(osv.dev)"
      # The href still points at the URL; only the link text is overridden, so
      # the osv.dev · <id> face it would otherwise have worn is gone.
      assert html =~ ~s(href="https://osv.dev/vulnerability/EEF-CVE-2026-9012")
      refute html =~ "osv.dev ·"
    end

    test "a broken-link row renders faint but stays clickable" do
      html = body(url: "https://example.com/a", tags: ["patch", "broken-link"])

      assert html =~ "text-base-content/40"
      assert html =~ ~s(href="https://example.com/a")
    end

    test "draws one pill by default and every tag on request" do
      attrs = [url: "https://example.com/a", tags: ["patch", "broken-link"]]

      first = body(attrs)
      all = body(attrs ++ [pills: :all])

      assert first =~ "patch"
      refute first =~ "broken-link"

      assert all =~ "patch"
      assert all =~ "broken-link"
    end
  end

  describe "sort_references/1" do
    test "advisory-tagged references sort first, stable within each group" do
      refs = [
        %{"url" => "a", "tags" => ["patch"]},
        %{"url" => "b", "tags" => ["vendor-advisory"]},
        %{"url" => "c", "tags" => ["mailing-list"]},
        %{"url" => "d", "tags" => ["vendor-advisory"]}
      ]

      assert Enum.map(CveView.sort_references(refs), & &1["url"]) == ["b", "d", "a", "c"]
    end

    test "patch-tagged references sort ahead of the rest, behind advisories" do
      refs = [
        %{"url" => "mailing-list", "tags" => ["mailing-list"]},
        %{"url" => "patch-1", "tags" => ["patch"]},
        %{"url" => "advisory", "tags" => ["vendor-advisory"]},
        %{"url" => "patch-2", "tags" => ["patch"]},
        %{"url" => "no-tags", "tags" => []}
      ]

      assert Enum.map(CveView.sort_references(refs), & &1["url"]) == [
               "advisory",
               "patch-1",
               "patch-2",
               "mailing-list",
               "no-tags"
             ]
    end
  end

  describe "registry_link/1" do
    test "hex and npm purls get a registry link" do
      assert CveView.registry_link("pkg:hex/bandit") ==
               {"Hex.pm", "https://hex.pm/packages/bandit"}

      assert CveView.registry_link("pkg:npm/%40acme/left-pad") ==
               {"npm", "https://www.npmjs.com/package/@acme/left-pad"}
    end

    test "an oci image on ghcr.io links its GitHub package page" do
      assert CveView.registry_link("pkg:oci/gleam?repository_url=ghcr.io%2Fgleam-lang%2Fgleam") ==
               {"Container registry", "https://github.com/-/gleam-lang/packages/container/package/gleam"}
    end

    test "an oci image on any other registry, or with none, has no registry link" do
      assert CveView.registry_link("pkg:oci/debian?repository_url=docker.io%2Flibrary%2Fdebian") ==
               nil

      assert CveView.registry_link("pkg:oci/redis") == nil
    end

    test "a github purl has no registry link (Repository covers it)" do
      assert CveView.registry_link("pkg:github/erlang/otp") == nil
    end

    test "no purl has no registry link" do
      assert CveView.registry_link(nil) == nil
    end
  end

  describe "id_name_chip/1" do
    test "renders the mono id, a separator, and the name, name span truncatable via name_class" do
      html =
        render_component(&CveView.id_name_chip/1, %{id: "CWE-444", name: "HTTP Request Smuggling"})

      assert html =~ "CWE-444"
      assert html =~ "·"
      assert html =~ "HTTP Request Smuggling"
    end

    test "a nil name renders only the bare id, no dangling separator" do
      html = render_component(&CveView.id_name_chip/1, %{id: "CWE-9999", name: nil})

      assert html =~ "CWE-9999"
      refute html =~ "·"
    end

    test "defaults to truncating the name (band chip usage)" do
      html =
        render_component(&CveView.id_name_chip/1, %{id: "CWE-444", name: "HTTP Request Smuggling"})

      assert html =~ "text-ellipsis"
      assert html =~ "whitespace-nowrap"
      refute html =~ "break-words"
    end

    test "truncate?={false} lets the full name wrap instead of ellipsizing (in-card usage)" do
      html =
        render_component(&CveView.id_name_chip/1, %{
          id: "CWE-78",
          name: "Improper Neutralization of Special Elements used in an OS Command",
          truncate?: false
        })

      assert html =~ "break-words"
      refute html =~ "text-ellipsis"
      refute html =~ "whitespace-nowrap"
      assert html =~ "Improper Neutralization of Special Elements used in an OS Command"
    end
  end

  defp render(entries), do: entries |> CveView.prose() |> Phoenix.HTML.safe_to_string()

  defp entry(media), do: [%{"lang" => "en", "value" => "the *value*", "supportingMedia" => media}]
end
