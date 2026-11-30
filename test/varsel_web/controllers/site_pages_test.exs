# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.SitePagesTest do
  use VarselWeb.ConnCase, async: false

  alias Varsel.CWE.View
  alias Varsel.CWE.ViewMembership
  alias Varsel.CWE.Weakness

  test "GET / renders the homepage with the activity chart", %{conn: conn} do
    conn = get(conn, ~p"/")
    body = html_response(conn, 200)
    assert body =~ "Erlang Ecosystem Foundation"
    assert body =~ "CVE publications by quarter"
    assert body =~ "<svg"
  end

  @content_pages [
    {"/scope", "Scope"},
    {"/contact", "Report a Vulnerability"},
    {"/cve-criteria", "CVE Assignment Criteria"},
    {"/security-policy", "Security Policy"},
    {"/data-licensing", "Data Licensing"},
    {"/data-sources", "Data Sources"},
    {"/coordinator-process", "Coordinator Process"},
    {"/maintainer-process", "Maintainer Process"},
    {"/guide", "Varsel Guide"},
    {"/guide/filing-a-case", "Filing a CVE"},
    {"/guide/review-and-publication", "Review &amp; Publication"},
    {"/guide/affected-versions", "Affected Versions"},
    {"/guide/record-conventions", "Record Conventions"},
    {"/guide/ai-tooling", "AI Tooling"},
    {"/guide/api-access", "API Access"},
    {"/guide/github-advisories", "GitHub Advisories"},
    {"/privacy-policy", "Privacy Policy"},
    {"/terms-and-conditions", "Terms &amp; Conditions"}
  ]

  for {path, needle} <- @content_pages do
    test "GET #{path} renders", %{conn: conn} do
      conn = get(conn, unquote(path))
      assert html_response(conn, 200) =~ unquote(needle)
    end
  end

  describe "links to sign-in-only paths" do
    setup do
      previous = Application.fetch_env!(:varsel, :test_deployment?)
      Application.put_env(:varsel, :test_deployment?, false)
      on_exit(fn -> Application.put_env(:varsel, :test_deployment?, previous) end)
    end

    test "carry rel=nofollow on every content page", %{conn: conn} do
      disallowed =
        for "Disallow: " <> prefix <-
              conn |> get("/robots.txt") |> response(200) |> String.split("\n"),
            do: prefix

      links =
        for {path, _needle} <- @content_pages,
            link <-
              build_conn()
              |> get(path)
              |> html_response(200)
              |> LazyHTML.from_document()
              |> LazyHTML.query(".prose a[href]"),
            [href] = LazyHTML.attribute(link, "href"),
            Enum.any?(disallowed, &String.starts_with?(href, &1)),
            do: {path, href, LazyHTML.attribute(link, "rel")}

      refute links == []
      assert Enum.reject(links, &match?({_path, _href, ["nofollow"]}, &1)) == []
    end
  end

  test "every page footer reaches the legal pages", %{conn: conn} do
    body = html_response(get(conn, ~p"/"), 200)

    assert body =~ ~s(href="/privacy-policy")
    assert body =~ ~s(href="/terms-and-conditions")
  end

  test "API samples reference the deployment's own URL", %{conn: conn} do
    body = html_response(get(conn, "/guide/api-access"), 200)

    assert body =~ "#{VarselWeb.Endpoint.url()}/mcp"
    refute body =~ "%BASE_URL%"
  end

  test "long pages render a table of contents with anchored headings", %{conn: conn} do
    conn = get(conn, ~p"/security-policy")
    body = html_response(conn, 200)

    # ToC nav + matching heading permalink anchor
    assert body =~ ~s(aria-label="Table of contents")
    assert body =~ ~s(id="introduction")
    assert body =~ ~s(class="anchor")
    assert body =~ ~s(href="#introduction")
  end

  test "GET /.well-known/security.txt is served", %{conn: conn} do
    conn = get(conn, "/.well-known/security.txt")
    assert response(conn, 200) =~ "Contact: mailto:cna@erlef.org"
  end

  # The file is PGP-signed with the cna@erlef.org key, so renewal is a manual
  # step. The margin leaves time to sign before the file expires.
  test "security.txt does not expire within the next 30 days", %{conn: conn} do
    conn = get(conn, "/.well-known/security.txt")

    [expires] =
      for "Expires: " <> value <- String.split(response(conn, 200), "\n"), do: value

    {:ok, expires, 0} = DateTime.from_iso8601(String.trim(expires))

    assert DateTime.after?(expires, DateTime.shift(DateTime.utc_now(), day: 30)),
           "security.txt expires at #{expires}. Renew the Expires field and sign the file again."
  end

  describe "OSV id redirect" do
    test "GET /osv/EEF-CVE-....html 301-redirects to the canonical CVE .html page", %{conn: conn} do
      conn = get(conn, "/osv/EEF-CVE-2025-48042.html")
      assert redirected_to(conn, 301) == "/cves/CVE-2025-48042.html"
    end

    test "GET /osv/all.json still serves the feed index", %{conn: conn} do
      conn = get(conn, "/osv/all.json")
      assert json_response(conn, 200) == []
    end
  end

  describe "canonical URL contract" do
    test "the old API Access URLs 301-redirect into the guide", %{conn: conn} do
      for path <- ["/api-access", "/api-access.html"] do
        assert redirected_to(get(conn, path), 301) == "/guide/api-access"
      end
    end

    test "GET /scope.html 301-redirects to the clean /scope", %{conn: conn} do
      conn = get(conn, "/scope.html")
      assert redirected_to(conn, 301) == "/scope"
    end
  end

  describe "GET /sitemap.xml" do
    setup do
      # A fresh persistent_term cache per test so a published record shows up.
      :persistent_term.erase({VarselWeb.SitemapController, :xml})
      :ok
    end

    test "lists home, the static pages, and every published CVE at its .html URL", %{conn: conn} do
      cve_id = "CVE-2025-48042"

      Ash.create!(
        Varsel.CVE.CveRecord,
        %{
          cve_json: %{
            "dataType" => "CVE_RECORD",
            "dataVersion" => "5.2",
            "cveMetadata" => %{
              "cveId" => cve_id,
              "state" => "PUBLISHED",
              "datePublished" => "2025-06-01T00:00:00Z"
            },
            "containers" => %{"cna" => %{}}
          }
        },
        action: :import,
        authorize?: false
      )

      conn = get(conn, "/sitemap.xml")
      body = response(conn, 200)

      assert response_content_type(conn, :xml) =~ "text/xml"
      assert body =~ "<urlset"

      base = VarselWeb.Endpoint.url()
      assert body =~ "<loc>#{base}/</loc>"
      assert body =~ "<loc>#{base}/scope</loc>"
      assert body =~ "<loc>#{base}/cves/#{cve_id}.html</loc>"

      # The document is encoded, not concatenated — so it parses.
      assert {:ok, {"urlset", _attrs, _children}} = Saxy.SimpleForm.parse_string(body)
    end

    test "lists a common-weaknesses root per switchable view, omitting memberless/deprecated/obsolete ones",
         %{conn: conn} do
      Ash.create!(
        Weakness,
        %{
          cwe_id: 707,
          name: "Improper Neutralization",
          abstraction: :class,
          status: :stable,
          description: "d"
        },
        action: :upsert,
        authorize?: false
      )

      # Has a member -> sitemap'd.
      Ash.Seed.seed!(View, %{
        view_id: 1000,
        name: "Research Concepts",
        type: :graph,
        status: :stable,
        objective: "o"
      })

      Ash.Seed.seed!(ViewMembership, %{view_id: 1000, cwe_id: 707})

      # No declared members -> not sitemap'd (would render an empty root).
      Ash.Seed.seed!(View, %{
        view_id: 1003,
        name: "No Members View",
        type: :graph,
        status: :stable,
        objective: "o"
      })

      # Has a member but deprecated -> not sitemap'd.
      Ash.Seed.seed!(View, %{
        view_id: 1100,
        name: "Retired View",
        type: :graph,
        status: :deprecated,
        objective: "o"
      })

      Ash.Seed.seed!(ViewMembership, %{view_id: 1100, cwe_id: 707})

      conn = get(conn, "/sitemap.xml")
      body = response(conn, 200)

      base = VarselWeb.Endpoint.url()
      assert body =~ "<loc>#{base}/common-weaknesses/1000</loc>"
      refute body =~ "<loc>#{base}/common-weaknesses/1003</loc>"
      refute body =~ "<loc>#{base}/common-weaknesses/1100</loc>"
    end
  end
end
