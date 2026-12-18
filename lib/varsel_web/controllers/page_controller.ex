# SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation
#
# SPDX-License-Identifier: Apache-2.0

defmodule VarselWeb.PageController do
  use VarselWeb, :controller

  alias Varsel.CVE
  alias VarselWeb.Charts
  alias VarselWeb.StructuredData

  def home(conn, _params) do
    latest =
      CVE.list_published_cve_records!(
        query: [limit: 3, select: []],
        load: [:cve_id, :title, :date_published, :purls],
        actor: nil
      )

    render(conn, :home,
      activity_data: Charts.cve_activity_data(),
      latest: latest,
      structured_data: StructuredData.home()
    )
  end

  @doc "301 a retired URL, such as an old Jekyll `<page>.html`, to the path that replaced it."
  def legacy_redirect(conn, _params) do
    conn
    |> put_status(:moved_permanently)
    |> redirect(to: conn.assigns.to)
  end

  # The page body is HTML compiled from priv/pages at build time.
  # sobelow_skip ["XSS.Raw"]
  def page(conn, _params) do
    # %BASE_URL% lets compiled page bodies (e.g. the API samples on
    # /guide/api-access) reference this deployment's own URL.
    page = Varsel.Content.get_page!(conn.assigns.page_id)
    body = String.replace(page.body, "%BASE_URL%", VarselWeb.Endpoint.url())

    render(conn, :page,
      page: %{page | body: body},
      page_title: page.title,
      structured_data: structured_data(page.id)
    )
  end

  defp structured_data("contact"), do: StructuredData.contact()
  defp structured_data(_page_id), do: nil
end
