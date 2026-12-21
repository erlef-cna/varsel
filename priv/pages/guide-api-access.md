%{
  title: "API Access",
  description: "Authenticated access to the CNA's workflow via GraphQL and MCP, with OAuth 2.1 or a personal API token"
}
---

The GraphQL and MCP APIs let you work with the CNA from your own tooling: report
vulnerabilities, work on cases, and run the CVE lifecycle steps your role allows.
Both need an account.

To read the published CVE and OSV records, use the public JSON endpoints, which
need no account. See [Data Sources](/data-sources).

## GraphQL

The GraphQL API is served at `/gql` and requires authentication: every
request must carry a bearer token. It exposes the reporting, case, CVE
lifecycle and user-management operations your role allows.

```bash
curl -X POST %BASE_URL%/gql \
  -H "content-type: application/json" \
  -H "authorization: Bearer <token>" \
  -d '{"query": "{ listPublishedCves { results { cveId title } } }"}'
```

Files attached to a report or comment go up as a multipart `Upload` and come
back in base64 as `contentBase64`.

## MCP

The [Model Context Protocol](https://modelcontextprotocol.io) server at
`/mcp` exposes the same operations as tools for AI agents such as Claude
Code, with attached files in base64. A typical client configuration:

```json
{
  "mcpServers": {
    "eef-cna": {
      "type": "http",
      "url": "%BASE_URL%/mcp"
    }
  }
}
```

## Authenticating with OAuth 2.1

Both surfaces accept OAuth 2.1 access tokens. Clients register themselves,
either by [dynamic client registration (RFC 7591)](https://www.rfc-editor.org/rfc/rfc7591)
or by using the HTTPS URL of a
[Client ID Metadata Document (CIMD)](https://client.dev/) as their
`client_id`, and discover the authorization server through the standard
metadata documents at `/.well-known/oauth-authorization-server`
and `/.well-known/oauth-protected-resource/mcp` or
`/.well-known/oauth-protected-resource/gql`. MCP clients do all of this
automatically starting from the discovery challenge of an unauthenticated
request — point them at the MCP URL, approve the consent screen in your
browser, and you are done.

Each surface is a separate protected resource, with its own scope: `mcp` for
the MCP endpoint, `gql` for GraphQL. A token is valid for one surface only.
Request it with that surface's scope, or with the `resource` parameter set to
the surface URL (RFC 8707). A token for the other surface is rejected with
`401`. A token without the surface's scope is rejected with
`403 insufficient_scope`.

To end a client's access, revoke it under *Connected applications* in your
[account settings](/settings/account){rel=nofollow}.

## Personal API Tokens

For clients without OAuth support, create a personal access token under
[API Tokens](/settings/tokens){rel=nofollow} (login required) and send it as an
`Authorization: Bearer` header. These tokens act as you on both surfaces
without scope restrictions, so prefer OAuth where possible and give manual
tokens an expiry.

## Fair Use

Every registered user gets full API access. This is deliberately
permissive: it lets you automate your interactions with the CNA with the
tooling of your choice, including submitting vulnerability reports.
Please behave yourself — should this openness be abused, we will restrict
API access.