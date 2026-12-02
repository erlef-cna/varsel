<!--
SPDX-FileCopyrightText: 2026 Erlang Ecosystem Foundation

SPDX-License-Identifier: Apache-2.0
-->

# Threat Model — Varsel

## 1. Header

- **Project:** Varsel, the CVE case-management service behind the Erlang
  Ecosystem Foundation's CNA (CVE Numbering Authority).
- **Versioning:** the model lives in the repository and moves with `main`. A
  report against a given version is triaged against the model as it stood at
  that version.
- **Status:** accepted. Each claim is verifiable in the code it cites, or the
  maintainer ratified it with the commit that added it.
- **Triage policy:** `strict`. Each disposition in §13 closes on this
  document's authority. §13 names one exception: a claim that rests on a
  login provider's behaviour is escalated, not closed.
- **Tiers:** a §8 property is `security-critical` or `correctness-only`. A
  violation of a `security-critical` property is handled as a vulnerability,
  and its severity is scored per report.
- **Relationship to `SECURITY.md`:** this document accompanies `SECURITY.md`
  and does not replace it. `SECURITY.md` holds the disclosure policy and a
  short Scope section that links here. This document is the detailed model.
- **Reporting:** a violation of a §8 property goes to the disclosure channel
  in `SECURITY.md`. A finding that §3 puts out of scope or that §9 disclaims
  is closed with a citation of this document and the section.

A file name in parentheses, such as (`router.ex`), points at the code a claim
rests on. Each §8 property (`P-…`), §9 disclaimer (`D-…`) and §11a known
non-finding (`KNF-…`) has a stable ID. Cite the ID, because numbers and order
can change.

**What Varsel is.** Varsel is a Phoenix/LiveView application in Elixir, on
the Ash framework, PostgreSQL and Oban. It manages the full lifecycle of CVE
records for the BEAM ecosystem: inbound vulnerability reports, reservation,
drafting and publication. It serves the resulting public CVE, OSV, CWE and
CAPEC data over HTML, JSON, GraphQL and MCP. It is the authoritative CNA
workbench. Authenticated points of contact move CVE IDs through a state
machine and, on publish, push CNA containers to MITRE's CVE Services API.
Everyone else reads the published data.

### Triager quick-start

> For an inbound finding:
>
> 1. **Find the privilege it needs.** Check it against the reachability
>    preconditions in §4. A finding that assumes a lower privilege than the
>    action requires is out of model.
> 2. **Find the input.** Look up the sink in the §6 trust table and note the
>    control kind. Control of a payload's bytes is a different finding from
>    control of its size alone.
> 3. **Find the contract dimension.** For atomicity, concurrency or resource
>    exhaustion, follow the §6 matrix row to the claim that owns it.
> 4. **Check the component.** If the finding lands in dev tooling or the mock
>    login, §3 applies. If it needs a non-`prod` build, §5a applies.
> 5. **Check the adversary.** §7 says who is in scope. POC privilege, host or
>    database access, and a TLS break are out.
> 6. **If the root cause is in a dependency,** apply §6b.
> 7. **Assign exactly one §13 disposition.** Follow that section's precedence
>    order and cite the section that licenses it. If none fits, the finding
>    is a `MODEL-GAP`. Revise the model per §12.

---

## 2. Scope and intended use

**Production intent.** The EEF CNA operates Varsel as a production service
for its own use. The deployment has one operator and one tenant. Varsel is
not a library and not a reusable or self-hostable product. There is one
authoritative instance and one test instance. Varsel is not designed for
third parties to run against their own CNA. Another CNA that is interested in
the tooling is welcome to reach out, but shared or self-hosted operation is
not a supported deployment shape today. (`README.md`)

**Primary use cases:**

- Authenticated CNA staff triage inbound vulnerability reports, build
  editorial *cases*, and publish CVE records to MITRE (`README.md`).
- The public reads published CVE, OSV, CWE and CAPEC data anonymously over
  HTML pages, JSON feeds and Atom/RSS. GraphQL and MCP serve the same data
  and require a login with an API key or an OAuth token. (`README.md`,
  `router.ex`, `graphql_socket.ex`)

**Deployment context.** Varsel is a public-facing web service behind TLS on
Fly.io. All configuration comes from environment variables and secrets
(`README.md`, `runtime.exs`). HTTPS termination and network-level DDoS
protection sit at the platform edge, not in the app.

**Caller roles.** There are four:

- **Anonymous / public.** Untrusted internet clients. They see only published
  data.
- **Authenticated user (no role / `nil`).** A logged-in user with no CNA
  role. Every new sign-in starts as one. Their rights:
  - Submit a vulnerability report, which opens a case they are assigned to.
  - Read their own reports.
  - Withdraw a case that cites a report of theirs, until a POC accepts it.
  - Manage their own API keys and sessions.
  - Set a notification address that one of their own linked providers
    reported.
  - Run the CVE validation actions (§6).

  On `Case` they see nothing until someone assigns them to a case, or a POC
  puts a case on a pre-disclosure list they subscribe to. Either gives them
  four rights on that case only: read, propose, comment, and react to
  comments. Neither gives them a direct write, the resolution of a proposal,
  or a lifecycle action other than the withdrawal above. The write rule has
  one exception: an assigned user may read the case's linked GitHub advisory
  again, which writes the stored copy (`GitHubAdvisoryLink.refresh`).
- **Supporter.** A CNA collaborator. A supporter opens cases. On a case they
  are assigned to, a supporter:
  - edits content,
  - resolves proposals,
  - requests review,
  - reopens the case,
  - takes the next free CVE ID,
  - splits the case,
  - adds people to it (`Case.grant_access`, invites).

  On an assigned case that is not accepted yet, a supporter takes the triage
  decisions: accept, reject, and merge into another case they are assigned
  to. A supporter cannot approve or publish, cannot name which CVE ID they
  take, and cannot assign themselves to a case. A case they see only through
  a pre-disclosure list gives them the access of a role-less user.
- **POC (point of contact).** The privileged CNA operator. A POC has full
  lifecycle authority, which includes publishing to MITRE, assigning roles
  and granting case access.

Below POC, the role says what kind of act someone may perform, and the
assignment says which case. A POC assigns anyone to any case. An assigned
supporter adds people to that case only.

A pre-disclosure list also says which case, for reading, commenting and
proposing only. Only a POC creates a list, subscribes users to it, puts a
case on it, and sees any of these. A subscriber sees the cases, not the list.

A *selector* list takes every open case whose affected packages match its
patterns, within its TLP and lead-time limits. It does so on its own and for
good. So whoever writes a case's affected packages also decides which
selector lists see the case. That writer is a POC, an assigned supporter, or
anyone whose proposal they accept. Only a POC writes the patterns and limits.

Roles live in `Varsel.Accounts.User.Role` (`:poc | :supporter`, plus `nil`).
(`user/role.ex`)

**How someone becomes a user.** Sign-in is OAuth-only, with GitHub or Hex.pm.
`Varsel.Accounts.User` has no password strategy, no magic link and no
confirmation strategy. The router still declares `reset_route`,
`confirm_route` and `magic_sign_in_route`, so those paths render. With no
strategy behind them, they cannot authenticate anyone. Either provider can be
left unconfigured. A half-configured one refuses to boot.

Registration is open: anyone with an account at a configured provider becomes
an authenticated user. Registering grants no role. Only a POC ever sets a
role, so the first one is set out of band. An operator with a shell on the
release runs `bin/promote-to-poc <user-id>` against an account that has
already signed in. A deployment with no POC stays without one until someone
with that access says otherwise (`release.ex`).

### Component-family table

| Family | Entry point | Touches outside process? | In model? |
| --- | --- | --- | --- |
| Anonymous read surface (CVE/OSV JSON, HTML, feeds, sitemap, CWE browser) | `/cves`, `/osv`, `/`, `/feed.*`, `/sitemap.xml`, `/common-weaknesses/:view_id[/:cwe_id]` | DB reads | Yes |
| Authenticated API (GraphQL, MCP). Login-gated, also for read tools | `/gql`, `/mcp` | DB reads/writes, workbench tools | Yes |
| GraphQL websocket. Login-gated like `/gql` | `/ws/gql` | DB reads/writes under policy | Yes |
| CVE validation actions, for any authenticated user | `validate_cve_record*` (MCP), `validate_cve*` (GraphQL) | cvelint subprocess, hex.pm egress | Yes (§6) |
| Auth surface (GitHub and Hex.pm OAuth login, OAuth 2.1 server, API keys, sessions) | `/auth`, `/oauth/*`, `/sign-in`, `/settings/tokens`, `/settings/account` | GitHub and Hex.pm IdPs, DB, CIMD egress | Yes (§6) |
| Account linking (attach a second provider to an existing account) | `/settings/account/link/start/:strategy` | IdP, DB | Yes (§6) |
| CNA workbench (cases, reports, CVE lifecycle, user management, notifications), as LiveView and GraphQL/MCP tools | `/cases`, `/users`, `/cves`, `/notifications`, `/settings/notifications`, GraphQL/MCP POC tools | DB, MITRE API, git egress | Yes |
| Manual GitHub request steps, with a one-time bearer token. A POC runs the command with `gh` where the App is not installed | `GET /api/github/manual/:id/request`, `POST /api/github/manual/:id/result` | DB reads/writes | Yes (§4, §6) |
| Render-time derivation (`exgit` git clone/fetch of package repos) | `Varsel.Cases.Derivation` | Outbound git to `repo_url` | Yes, a key boundary (§4) |
| Catalog sync (CWE/CAPEC/OTP-versions), as Oban jobs | scheduled workers | Outbound HTTPS to fixed hosts | Yes (trusted-source egress) |
| `cvelint` subprocess (validates rendered CVE JSON) | `Varsel.CVE.Cvelint` | `Exile`, record piped to stdin | Yes |
| Dev tooling (LiveDashboard, Oban Web, AshAdmin, Swoosh mailbox, storybook, error preview) | `/dev/*` | DB, mail | No (§3). Absent from prod builds |
| Mock login (unauthenticated sign-in as a dummy user of any role) | `/auth/user/mock/callback` | DB | No (§3). Absent from prod builds |

### Unauthenticated LiveViews

A socket serves part of the anonymous surface. Every LiveView mounts for any
caller, and the first action it runs decides (§4). Three serve content to an
anonymous caller:

| LiveView | Reached by | Mounted with |
| --- | --- | --- |
| CVE list (`CveListLive`) | its own route, `/cves` | the `q` and `offset` query params |
| CWE browser's CVE table (`CommonWeaknessesCveTableLive`) | `live_render` from the `/common-weaknesses` pages | a view id and a CWE id |
| Affected-version checker (`AffectedCheckerLive`) | `live_render` from the CVE detail page | the record's affected-package list |

There is no plugin, extension or user-defined-function loader. The MCP tool
list (`router.ex`) and the GraphQL queries and mutations (the domains'
`graphql` blocks) are fixed at compile time. The app loads no code
dynamically from any actor.

---

## 3. Out of scope (explicit non-goals)

- **Multi-tenant / third-party self-hosting.** Varsel is not built to isolate
  multiple independent CNAs on one instance; there is no tenant model
  (`no multitenancy anywhere`, verified). Reports premised on
  tenant-to-tenant isolation are out of model.
- **Attackers who already hold a POC account.** A POC is a fully trusted CNA
  operator with authority to publish to MITRE, assign roles, and reach every
  outbound integration. Threats that require *being* a POC (or convincing one
  to act) are governance/insider concerns, not product security boundaries.
- **Attackers with access to the private cluster network.** The nodes cluster
  over BEAM distribution on Fly's private 6PN segment (§5), which is trusted:
  `RELEASE_COOKIE` guards against a node joining a cluster it was not meant to,
  not against an attacker already on that network
  (<https://www.erlang.org/doc/system/distributed.html>). Reports premised on
  reaching the distribution port, or on observing inter-node traffic, are out
  of model.
- **The developer tooling under `/dev/*`.** It lives in the `dev/` directory,
  which `elixirc_paths/1` compiles **only** for `:dev` and `:test`, so
  `VarselWeb.DevRouter`, its routes and the dev-nav component do not exist in
  a production build at all. What those tools do is out of model; that they
  are absent is the property.

- **The mock login** (`/auth/user/mock/callback?role=…`) — a deliberate, total
  authentication bypass that signs the caller in as a dummy user of any
  requested role, **POC included**, with no credential. Where it exists it
  **voids every §8 authorization property**. A compile-time `Mix.env/0` check
  is what keeps it out of a production build (§5a); there is no runtime flag
  and no configuration override.

  Findings against its behaviour are `OUT-OF-MODEL: unsupported-component`. A
  finding that a *production build declares it* is a build/deployment error
  (§10), not a code defect. (`router.ex`, `user.ex`)
- **The `cvelint` and `exgit` third-party tools themselves.** Varsel invokes
  them; bugs *inside* them are upstream (see §6b). Varsel owns only how it
  feeds them.
- **Correctness of the CVE/OSV data content.** Whether a published advisory
  is factually accurate or complete is an editorial/CNA-process matter, not a
  security property of this software.
- **Availability, and denial of service by request volume.** No uptime,
  latency or throughput guarantee is made, and resisting volume-based DoS is
  **not a goal of this application**. Request-rate defense belongs at the
  platform edge. Varsel bounds what a *single*
  operation can consume (§8) and nothing more: a report that some endpoint can
  be called often enough to degrade the service is out of model, whatever the
  endpoint. The one in-app exception, a daily cap on report submission below a
  CNA role, is an abuse mitigation for a surface that stores rows — not the
  start of a general rate-limiting posture (`P-INTAKE`).

---

## 4. Trust boundaries and data flow

```mermaid
flowchart LR
  anon[Anonymous]
  user[User, supporter, POC]
  hex[hex.pm service]
  repohost[Repository host]
  commenter[GitHub commenter]

  subgraph fly[Fly.io edge, TLS]
    subgraph app[Varsel]
      web[HTML, JSON, feeds]
      api[GraphQL, MCP]
      oauth[OAuth server]
      intake[hex.pm intake]
      policies{{Ash policies}}
      jobs[Oban jobs]
      db[(PostgreSQL)]
    end
  end

  mitre[MITRE]
  github[GitHub]
  smtp[SMTP relay]
  cimd[client_id URL]

  anon --> web
  anon --> oauth
  user --> web
  user --> api
  hex -- service token --> intake
  web --> policies
  api --> policies
  intake --> policies
  jobs --> policies
  policies --> db
  oauth -- CIMD fetch --> cimd
  jobs -- publish, import --> mitre
  jobs -- advisories --> github
  commenter -- comments, read by the poll --> github
  github -- comment poll --> jobs
  jobs -- mail --> smtp
  jobs -- git fetch --> repohost
```

The **primary trust boundary is authentication + role**. Every Ash resource
is guarded by `Ash.Policy.Authorizer`, with two exceptions named below:
`CveValidation`, which holds no data, and the audit trail's version resources,
which no surface exposes. The web pipelines
(`router.ex`) resolve a user from one of three credential types (API key,
session JWT, OAuth 2.1 bearer) and every action re-applies its policy. Two
more tokens name a system or a single request, and are described below. There
is no "inside the app, everything is trusted" zone — even LiveView mounts
re-run authorization on refetch (pervasive `policies do` blocks; `config.exs`
sets `no_filter_static_forbidden_reads?: false`).

**Some actors are systems rather than people.** `Varsel.Service` defines one
actor per internal system (`service.ex` lists them). Each is built only by
the subsystem it names, carries no role, and may do exactly what the policies
naming its system grant. `identity_claim` has several builders: the case
changes that resolve a provider handle to an account. One of the actors sits
on a request boundary:
`/api/hex/reports` takes reports from hex.pm, which submits on a reporter's
behalf and so cannot present that reporter's credential, and
`/api/hex/erasures` takes hex.pm's notice that it erased an account it had
named to us. The token proves
which system is calling, and the request then runs as that system. So the
boundary there is the same one as everywhere else, with a non-human on the
other side of it. (`router.ex`, `hex_service_auth.ex`, `service.ex`)

**One route group authorizes on a token bound to one row.**
`/api/github/manual/:id/request` and `/result` take no login. A POC who
prepares a `GitHubManualRequest`, on the GitHub tab or on the cases console,
gets a one-time token, shown once in a command. It is an AshAuthentication
token of that POC with the purpose `github_manual`, a 15-minute life and the
request's id as a claim, stored in the tokens table like every token the app
mints. The library marks any purpose other than `user` unusable as a bearer
credential, so it cannot stand in for a session. The controller finds the
request by its id as the `github_manual` system, and the token then decides
the step: it verifies, carries that purpose, names the request's user and
the request, is stored with that purpose, and is not revoked. Recording the
answer revokes it in the same transaction, and as the POC who prepared the
request, through link and case actions that also demand the POC role and a
stamp only that recording step sets. The request belongs to its token's row,
so the token expunger, which deletes expired tokens every 12 hours, deletes
the request with it. (`github_manual_request.ex`, `mint_token.ex`,
`token_matches.ex`, `record_answer.ex`, `github_advisory_link.ex`)

**The boundary is enforced in one place.** The router runs a single
`:live_user` hook that resolves the actor and nothing else; it does not gate
routes by role, and there is no route-level allowlist to keep in step with
the policies. A caller who requests a page they may not have reaches the
LiveView, the first action it runs refuses, and the refusal is what produces
the error page. The console's own affordances are drawn the same way — a
button appears because `Ash.can?` says the action would run, not because a
role was matched in the template. The practical
consequence for a triager: **a report that a UI element is visible to the
wrong actor is a policy question, not a routing question**, and the same
policy is what refuses the request behind it. (`router.ex`,
`live_user_auth.ex`)

**Refusal is not the only way a policy says no.** Ash policies come in two
flavours and they fail differently. A *strict* check (`actor_present()`,
`actor_attribute_equals`) is decided before any query runs and produces a
`Forbidden` error; a *filter* check (`relates_to_actor_via`,
`expr(id == ^actor(:id))`) authorizes the action and narrows the rows, so an
unauthorized caller gets an **empty result, not an error**. Both are correct
outcomes. The top-level private resources carry a strict policy on reads, so
an anonymous read refuses outright rather than returning nothing.

**Those strict policies match reads only.** A policy that matches an action and
grants is the whole decision for it, so a policy matching every action would
decide every action no other policy names. Scoping the strict grants to
`action_type(:read)` leaves each write to be named by a policy of its own, and
an action no policy names is refused. **A new action on any resource is
forbidden until someone writes a policy for it** — that is the property to
check a report against, not the framework's default.

**Updates on the three state-machine resources are the exception.** `Case`,
`CveRecord` and `Proposal` each open with a policy that matches every update
and grants on a valid transition (`AshStateMachine.Checks.ValidNextState`). A
new update on one of them is therefore **permitted to everyone** until a
policy names it. Each update that only a job may run is named in a policy that
forbids it, so only the AshOban bypass reaches it.

`Case`'s strict policy asks only that someone is signed in; *which* cases they
may see is decided by the filter policy after it, so a role-less caller is
**filtered to the cases they are assigned to or that a pre-disclosure list
they subscribe to holds** — an empty list when there are none — rather than
refused. `GitHubAdvisoryLink` and
`CommentReaction` carry the same strict gate. Every other private resource (case children, proposals,
comments) is filter-scoped the same way. Reading each
resource as an anonymous actor and as a role-less one bears this out: the
strict resources refuse the anonymous caller, the filter-scoped ones return
zero of the rows that exist. **An "empty list" is therefore not evidence of a
missing policy**, and
a report premised on a private resource returning `{:ok, []}` rather than an
error is out of model. (all `policies do` blocks)

**A write can also fail because the row moved.** The three state-machine
resources (`Case`, `CveRecord`, `Proposal`) carry an
optimistic lock on their updates: a write binds to the version of the row the
caller loaded, and if the row has changed since, the write fails with a
stale-record error and the whole transaction rolls back — including anything a
hook already did inside it. State-machine transitions are likewise validated
against the stored row, not the caller's copy. Both are correct outcomes of
concurrent editing, not races: the caller reloads and retries against current
state. The updates outside the lock are `Case.refresh_derivation`, which
rewrites only derived caches and runs nested inside `:publish`,
`Case.grant_access` and `Case.report_to_github`, which write a child row and
nothing on the case, `Case.set_predisclosure_lists` and
`Case.sync_predisclosure_lists`, which write only the lists' join rows, and
`Case.remind_disclosure_overdue`, which runs on a schedule and writes only its
own bookkeeping. (`case.ex`, `cve_record.ex`, `proposal.ex`)

**Every change is also written to an audit trail.** A versioned resource
writes a version row for each change, with the changed fields and the acting
account. The rows hold case content, comment bodies and report payloads. They
leave out email addresses, tokens and sign-in details. A version resource has
no policy authorizer, and no page, GraphQL type or MCP tool exposes one. A
daily job deletes each version one month after it was written.
(`Varsel.AuditTrail`, the `paper_trail` blocks)

**The websocket carries the same login requirement as `/gql`.** A socket has
no `conn`, so `/ws/gql` authenticates the connection itself in `connect/3`,
from an API key or an OAuth token in the connect params. The resolved actor
is put into the
Absinthe context, so policies apply to socket-borne documents as they do to
posted ones. (`graphql_socket.ex`, `endpoint.ex`)

**A socket's authority ends when its credential does.** A socket resolves its
actor once at connect and keeps it, so withdrawal is pushed to the connection:
deleting an API key closes the sockets it opened, a role change or account
deletion closes that user's sockets, and a credential carrying an expiry (an
OAuth token, or an API key with `expires_at`) closes its socket at that
moment. (`socket_disconnect.ex`, `disconnect_sockets.ex`, `graphql_socket.ex`)

**Data flow across the boundary:**

1. **Public read** — anonymous request → read action → policy filters to
   `state == :published` (CVE) or `always()` (OSV/CWE/CAPEC) → serialized
   JSON/HTML. No write path. (`cve_record.ex`, `osv_record.ex`)
2. **Report intake** — authenticated user → `Case.submit_report`
   (`actor_present()`) → arbitrary `report_json` persisted, and a case in
   `:submitted` opened with the submitter assigned → a `report_submitted`
   notification to every POC, in-app and as a content-free email per their
   preferences; the payload itself never leaves the authenticated console
   (`case.ex`, `take_report.ex`, `notifications/`). A maintainer submits a
   GitHub advisory the same way through `Case.submit_from_github_advisory`:
   the advisory is read from GitHub as them (§6), and the case opens with its
   title and linked to it, with no report.
3. **hex.pm report intake** — hex.pm (service token, no user) →
   `Case.submit_report_from_hex` → report, and a case in `:submitted` that gives the
   reporter and the maintainers hex.pm named access at once: an assignment
   for a handle someone here owns, a case invite (and its email) for any
   other. The invites carry **third-party email addresses for people who
   never signed up here**: the app's only store of personal data about
   non-users. (`P-CONTACT`; `hex_report_controller.ex`, `take_report.ex`,
   `admit_named_people.ex`)
4. **hex.pm erasure notice** — hex.pm (service token, no user) →
   `erase_hex_contact` → clears the address on the hex.pm case invites
   matching the username or address.
   (`hex_erasure_controller.ex`, `case_invite.ex`)
5. **Manual GitHub request** — POC prepares a request on the GitHub tab of
   a case whose repository has no App installation → the POC's terminal
   fetches the body (`GET …/request`), sends it to GitHub with `gh api` as
   the POC's own GitHub account, and posts GitHub's answer (`POST …/result`)
   → the answer is stored on the case's `GitHubAdvisoryLink`, as the POC.
   Varsel itself makes no GitHub request for it.
   (`github_manual_controller.ex`, `record_answer.ex`)
6. **Editorial** — POC/assigned-supporter → case + child rows (facts) →
   **render-time derivation clones `repo_url`** → rendered CNA container
   (`derivation.ex`, `git_repo.ex`).
7. **Publish** — POC → `request_publish` → Oban worker → **MITRE CVE
   Services API** (outbound, authenticated with CNA API key)
   (`cve_record.ex`, `mitre_cve_api.ex`).

### Reachability preconditions (the triager's first test)

For a finding to be **in model**, it must be reachable at the privilege it
claims:

- **Anonymous read surface** (HTML/JSON/feeds, the CWE browser, and the
  unauthenticated LiveViews of §2) — reachable from anonymous HTTP. A finding is
  in-model only if it lets an anonymous caller read a non-`published` record, or
  read a resource whose policy is not `always()`-public. (GraphQL/MCP expose the
  same reads but require a login, so a "public data over GraphQL/MCP" claim is
  really an *authenticated*-read claim.)
- **`repo_url` git egress** — reachable only by a **POC or a supporter
  assigned to that case** (the `AffectedPackage` create/update policy is
  `role == :poc OR (role == :supporter AND the row's case has a
  CaseAssignment to the actor)`). An assigned user with **no role** can only
  propose one, so a supporter or POC accepting the proposal is what reaches
  the host. A finding here that assumes an *ordinary* authenticated user, an
  assigned role-less collaborator, or an anonymous caller controls `repo_url`
  is out of model. (`affected_package.ex`)
- **CIMD `client_id` egress** (`/oauth/authorize`) — reachable by **anyone**,
  and the lowest privilege from which Varsel can be made to open an outbound
  connection. The caller picks the URL; the fetcher decides whether it is
  reached (public-resolving https host, pinned connect, no redirects, bounded
  body and time — §6). A finding here is in model at *anonymous* privilege,
  and one that reaches a non-public address is in model outright. Volume is
  §3. (`oauth2_server.ex`)
- **Report intake** — reachable by **any authenticated user**. `report_json`
  is fully attacker-controlled at that privilege; the downstream sink, the
  triage UI, is the question.
- **hex.pm report intake and erasure notice** (`POST /api/hex/reports`,
  `POST /api/hex/erasures`) — reachable by **anyone holding a signing key
  from the configured key set**, and by no one else. The ES256 service token
  is checked by a plug on its own pipeline, which is the only thing that
  builds the actor `submit_report_from_hex` and the erasure actions demand. Its
  audience is the configured URL of the route it is posted to, so a token
  for one route is refused at the other. A finding
  premised on an *unauthenticated* caller reaching it is out of model unless
  the token check itself is defeated; an absent or unparseable key set admits
  nobody. Reaching the action from another surface gains nothing on its own,
  since the actor is what it authorizes on.
  (`hex_service_auth.ex`, `service_token.ex`, `service.ex`)
- **Manual GitHub request steps** (`GET /api/github/manual/:id/request`,
  `POST /api/github/manual/:id/result`) — reachable by **anyone holding the
  request's one-time token**, for 15 minutes and until its answer is
  recorded. Only a POC who may run the action the request stands in for, on
  that case or link, prepares one. An open names neither, since the case does
  not exist until the answer arrives. The POC role alone authorizes it, which
  is the question `open_from_github_advisory_attested` asks as well. The
  holder can
  read that request's body, which is case content a push or report would
  send, and post one answer. A finding premised on reaching either step
  without the token is out of model unless the token check itself is
  defeated.
  (`github_manual_request.ex`, `may_run_action.ex`, `token_matches.ex`)
- **CVE validation** (`validate_cve_record`, `…_schema`, `…_cvelint`,
  `…_hex_packages`, `…_eef`) — reachable by **any authenticated user**, over
  GraphQL and MCP. These actions read nothing and write nothing: they take a
  CVE record as an argument and report what is wrong with it, so there is no
  state for a policy to protect and `Varsel.CVE.CveValidation` carries no
  authorizer. The login gate on those two surfaces is the access control.
  It is still the lowest privilege from which the **cvelint subprocess** and
  **hex.pm egress** can be driven, with fully caller-supplied JSON, so a
  finding in those sinks is in model at *authenticated-user* privilege — not
  POC.
- **Catalog sync / MITRE import** — the egress targets are compile-time
  constants (the CWE/CAPEC/OTP-versions URLs) or an operator-configured
  endpoint (`MITRE_CVE_API_BASE_URL`, and `HEX_BASE_URL` for hex.pm); no actor
  picks where these requests go.
  A finding premised on an *actor controlling those URLs* is out of model.
- **CVE lifecycle writes** — POC-only. The one step reachable below POC is
  the assignment of the next free CVE ID, which a supporter triggers on an
  assigned case through `Case.assign_cve_id` (§2).
- **A visible button is not a reachable action.** The console decides what to
  draw by asking the same policies that authorize the request, so the two
  agree by construction rather than by upkeep. A
  finding that an affordance is *shown* to the wrong actor is in model only if
  the underlying action also runs for them; if the click is refused, the
  affordance is a cosmetic defect, not an authorization one.
  (`case_detail_live.ex`, `cve_list_live.ex`)

---

## 5. Assumptions about the environment

- **Runtime:** Elixir/OTP on the BEAM; PostgreSQL as the only datastore;
  Bandit HTTP server; Oban for background jobs. Memory-safe runtime — the
  memory-corruption class that dominates C-library models is **not
  applicable** here. (`mix.exs`, `config.exs`)
- **Deployment:** behind TLS (Fly.io); `PHX_HOST` and all secrets supplied by
  environment. In prod the app **forces HTTPS and sends HSTS**: `force_ssl`
  redirects any plaintext request and sets a 2-year `Strict-Transport-Security`
  header with `includeSubDomains` and `preload`. TLS is terminated at the
  Fly.io edge, so the original scheme is read from `x-forwarded-proto`
  (`rewrite_on`) rather than the socket. A request whose host is `localhost`
  or `127.0.0.1` is exempt from the redirect, for health checks that reach
  the listener directly. (`prod.exs`)
- **Clustering:** prod runs more than one machine, clustered over BEAM
  distribution on Fly's private IPv6 network (6PN); peers are discovered by DNS
  and admitted by a shared `RELEASE_COOKIE`. The app assumes that segment is
  org-private — distribution is not exposed publicly, and reaching it is what
  §3 puts out of scope. Three controls travel over cluster PubSub: the socket
  disconnects when authority is withdrawn (§4), the report rate limit
  (`P-INTAKE`) and the replay check on hex.pm service tokens. A node outside
  the cluster does not see them. (`env.sh.eex`, `release.yml`, `fly.toml`)
- **Time/clock:** the git-derivation cache and OAuth token expiry rely on a
  monotonic and wall clock respectively; no assumption beyond a
  correctly-set host clock.
- **Secrets at rest:** OAuth client secrets and the `report`/case data are
  protected by DB access control. The access and refresh tokens that a
  provider sign-in stores on its identity are encrypted with the
  Cloak/AES-GCM vault (`CLOAK_KEY`, `runtime.exs`, `user_identity.ex`).
  `HEX_SIGNING_KEY` is the private key that signs Varsel's
  own requests to hex.pm and is held by the environment only
  (`service_token.ex`). The GitHub credentials follow below.

**GitHub credentials.** A GitHub API request carries one of three credentials
(`credentials.ex`):

- **The App's JWT**, signed with `GITHUB_APP_PRIVATE_KEY`, which the
  environment holds. It lists the App's installations and mints installation
  tokens (`app.ex`).
- **An installation token**, stored on its installation's row and encrypted
  with the Cloak vault. It is minted without narrowing, so it covers every
  repository of its installation with all the App's permissions. A POC, the
  public-read path and the advisory comment poll may get one. The home
  organization's token serves the global advisory database, handle lookups
  and the OTP versions table. An installation's token lists its
  repositories. The comment poll reads the discussion of a linked advisory
  with its repository's token, on a schedule with no person asking
  (`installation.ex`, `sync_comments.ex`).
- **A person's App user token**, stored at their GitHub sign-in and encrypted
  with the same vault. It reaches only what both the person and the App can
  reach. It expires after eight hours, and the refresh token stored with it
  renews it before use. It is used only as that person: for advisory reads
  and writes, for listing an organization's owners and team members, and for
  listing the App's installations that the person reaches and the
  repositories of each that the person can access. That listing runs as an
  Oban job after each GitHub sign-in and again once the last one is an hour
  old, so the job also renews the token while the person is away
  (`user_token.ex`, `refresh_access_token.ex`, `advisories.ex`,
  `organizations.ex`, `sync_github_installations.ex`).

**The caller-first rule.** A request on a repository uses the caller's own
token, and only when the caller's login reaches the App's installation on
that repository. GitHub then attributes the request to the caller and decides
whether they may make it. For a POC only, the request goes with that
installation's token in four cases: the POC has no GitHub identity, their
login does not reach the installation, their own token does not renew, or
GitHub answers their request with 404 or 403. GitHub attributes such a write
to the App. Which installation covers a repository, and which logins reach
it, come from the synced rows, so a request finds them without asking GitHub.

With the App configured nothing goes to GitHub anonymously. Without it, handle
lookups and the OTP versions table do.

**What the app does to its host (side-effect inventory):**

- **Opens outbound network connections** — yes: to MITRE (`cveawg`,
  `cwe.mitre.org`, `capec.mitre.org`), to GitHub and hex.pm as OAuth IdPs
  and for handle lookups, to the GitHub API for the OTP versions table,
  organization owner and team member listings, repository permission reads,
  advisory reads and writes, the comments on a linked advisory read and
  written, and the App's installation syncs (`client.ex`, `app.ex`), to
  `repo.hex.pm` for the package registry, to
  the SMTP relay,
  **to the public https URL an anonymous caller hands `/oauth/authorize` as
  a CIMD `client_id`** (see §6), and — critically — **to the public https
  host a case's `repo_url` names** during derivation (see §6). Each GitHub
  request carries one of the credentials above.
- **Spawns a subprocess** — yes: the `cvelint` binary, run directly with a
  fixed argument list and fed the CVE JSON on its stdin (`cvelint.ex`).
- **Sends email** — yes, to any user's `notification_email` via SMTP, gated by
  that user's own per-kind and delivery-mode preferences, and one invite email
  per case invite to a person with no account, at the address GitHub or hex.pm
  reports for the handle or, when the provider lists none, the address the
  inviter supplies. (`emails.ex`, `resolve_contact.ex`)
- **Writes to disk** — no. `cvelint` reads from stdin, and `exgit` and the
  catalog unzip are **in-memory** (`cvelint.ex`, `weakness.ex`, `git_repo.ex`).

**Derivation is one process per repository.** Every git clone, fetch and
graph walk runs inside a per-`repo_url` GenServer
(`Varsel.Cases.Derivation.GitRepo.Server`, started on demand under a
Registry + DynamicSupervisor), so one slow or hostile `repo_url` occupies
only its own server while other repositories derive concurrently. The
bounds in §8 cap a single server: its work time, its memory and its walk. A
server that passes its time or memory bound is killed and not restarted.
Each server holds its
repository's commit-object store in memory for its lifetime and releases it
when it expires, so memory grows with the number of **distinct URLs derived
within one TTL window** — there is no count-based eviction. That is bounded
in practice by the POC/assignee privilege needed to add a package (§4).
(`git_repo.ex`, `git_repo/server.ex`, `application.ex`)

### 5a. Build-time and configuration variants

| Knob | Default | Effect on model |
| --- | --- | --- |
| `MIX_ENV` (compile) | `prod` for releases | **A release built from any other env exposes an unauthenticated POC sign-in, and this model no longer holds.** It is the **only** switch governing the `/dev/*` tooling and the mock login (§3): a non-`prod` build compiles the `dev/` directory and declares the mock strategy, and the dashboard dependencies are themselves `only: [:dev, :test]`. There is no runtime or configuration override — building with `MIX_ENV=prod` is the whole control. (`mix.exs`, `dev/`, `user.ex`) |
| `TEST_DEPLOYMENT` (runtime) | `true` | When true, serves a disallow-all `robots.txt`, `X-Robots-Tag: noindex`, and a warning banner. **Must be set `false` on the real production instance.** Not a security control — an indexing/labeling one. (`config.exs`, `runtime.exs`) |
| `PHX_HOST` (runtime) | none (required) | The public host name. It sets the endpoint URL, the origin that sockets accept, the OAuth issuer, the audience of `/mcp` and `/gql` tokens, the provider callback URL and the hex.pm intake audience. Unset, the app does not boot. (`runtime.exs`) |
| `HEX_BASE_URL` (runtime) | `https://hex.pm` | The host that is the Hex.pm identity provider, and that receives handle lookups and the signed contact lookup. (`runtime.exs`) |
| `DNS_CLUSTER_QUERY`, `RELEASE_COOKIE` (runtime) | unset | Clustering. Unset, a node runs alone and the controls that travel over PubSub stop at that node (§5). (`runtime.exs`, `env.sh.eex`) |
| `MITRE_CVE_API_BASE_URL`, `_ORG`, `_USER`, `_KEY` | none (all four required) | Point the publish pipeline at a MITRE endpoint and hold its credential. Every configured endpoint (including MITRE's shared staging, `cveawg-test`) is a real remote system — the pipeline has no in-app dry-run or sandbox, so any publish leaves the machine (see §9, "false friend"). (`mitre_cve_api.ex`) |

**Support posture.** Only `MIX_ENV=prod` is a supported production build. The
mock login fails loudly rather than silently where it *is* present: the
sign-in page lists it beside the real providers, and every page carries a
visible dev-tools launcher. Both variants that matter — a release built from a
non-`prod` env, and `TEST_DEPLOYMENT` left true — are operator-deployment
errors rather than defects, and §10 states them as operator obligations.

---

## 6. Assumptions about inputs

**Default trust posture.** All Ash action parameters are treated as
attacker-controlled at the privilege of the actor allowed to call the action;
Ash validates types and the policies gate who calls what. The exceptions
worth tabulating — where the *content* of an input reaches a sensitive sink —
are below.

`Control kind` names what the actor actually controls, because the answer
changes the disposition: controlling a payload's bytes is a different finding
from controlling only its size.

| Surface | Parameter | Control kind | Attacker-controllable? | Sink / caller must |
| --- | --- | --- | --- | --- |
| `Case.submit_report` | `report_json`, `report_body`, `summary`, `advisory_url` | data + size | **Yes — any authenticated user** | Persisted (size-capped, and rate-capped for a role-less reporter — §8); triage UI (escaped, §6a/§8). The resulting notification emails are content-free (link only), so the payload never leaves the authenticated console. |
| `Case.submit_report_from_hex` (`/api/hex/reports`) | `summary`, `description`, `package` | data + size | **Yes — whoever holds a configured signing key**, on behalf of a hex.pm user who is not authenticated here | Persisted whole in `report_json`; same triage UI and content-free notification emails as a web report. |
| `Case.submit_report_from_hex` | `reporter` / `maintainers` (`username`, `email`) | data | **Yes — same** | Each handle becomes access to the report's case: read, propose and comment while a POC decides, the report payload included. The reporter's handle is stored on the report, and a later hex sign-in with it makes that account the reporter. hex.pm asserts these people are real and their addresses verified; we store the assertion, not a verified fact (§7) |
| `erase_hex_contact` (`/api/hex/erasures`) | `username`, `email` | data | **Yes — whoever holds a configured signing key** | Clears `email` on every hex.pm invite matching either, cancelling an invite email not yet sent. Nothing else is written and nothing is returned, so a key holder can blank any hex.pm-named person's address and learns nothing (§10 item 10) |
| `Comment.post` | the mentions in `body` (`[@name](mention:<id>)`) | resource name | **Yes — POC / assigned user**, naming any account id | Name who gets a `:mentioned` notification. Only a POC or a user assigned to the case is notified, so a mention tells no one outside the case that it exists, and the notification is content-free like every other (`fan_out.ex`, `mentions.ex`) |
| GitHub comment poll (`Comment.sync_from_github`) | the body, author login and URL of each comment on a linked advisory | data | **Yes — whoever may comment on that advisory at GitHub**, who need not have an account here | Stored as a case comment, length-bound (§8), and rendered through the comment sink of §6a. A new or changed comment raises a content-free notification to the case's people (`sync_comments.ex`) |
| `Case.grant_access` / `CaseInvite.invite` | `email` | data | **Yes — POC / assigned supporter only** | One outbound invite email to that address, accepted only when the handle's provider lists no address for the account and refused when it lists a different one. An address needs an `@` and no whitespace or control character (`Varsel.Types.Email`). One email per address per case (`resolve_contact.ex`) |
| `AffectedPackage` create/update | `repo_url` | resource name | **Yes — POC / assigned supporter only**; constrained to `https://` and to a host that resolves to a public address | `Exgit.clone(repo_url)` → outbound https git egress to a public host (§4, §9) |
| `AffectedPackage` create/update | the repository *contents* at that `repo_url` | data + size | **Yes — whoever runs that host**, who need not hold a role here (§7) | Commit graph fetched and walked in memory, bounded per derivation (§8); parsed by `exgit` (§6b). The repository's release tags decide the affected versions that the case renders into the published CVE and OSV record (`reachability.ex`) |
| `Case.report_to_github` | `owner`, `repo`, `description` | resource name + data | **Yes — POC / assigned supporter only**, on an unlinked case in `:draft` or `:review`, decided before the write (`case.ex`) | `owner` and `repo` become path segments of one `api.github.com` read and one write, encoded; the host is fixed. The client refuses a path parameter that is `.`, `..` or holds a character outside GitHub's name set (`Varsel.GitHub.Client`). The read asks whether the caller administers the repository. The write then carries the description and the case's content to that repository's maintainers as a private vulnerability report, or opens a draft advisory there when the caller administers it. Both follow the caller-first rule (§5). A POC's fallback opens a draft advisory directly, with the App's installation token on that repository (`report_to_github.ex`, `credentials.ex`, `repositories.ex`, `advisories.ex`) |
| `Case.open_from_github_advisory` / `Case.submit_from_github_advisory` / `GitHubAdvisoryLink.link` | `advisory_url` | resource name | **Yes — POC / supporter** (open), **any authenticated user** (submit), or **POC / assigned supporter** (link) (`case.ex`, `github_advisory_link.ex`) | A submission takes only a repository advisory and writes only its title onto the case. A role-less caller has no credential but their own token, so a submission reads only what their own GitHub login sees on a repository the App's installation reaches them on (`advisory_url.ex`). Parsed into the owner, repository and GHSA id of one `api.github.com` read, path-encoded; the host is fixed. A repository advisory is read under the caller-first rule (§5). A global database entry is read with the home organization's installation token (`credentials.ex`). The answer is stored whole on the link and compared as data (`fetch.ex`, `advisories.ex`, `store_advisory.ex`). Opening a case from it writes the advisory's prose into the case markdown, which renders through the sanitizing sinks of §6a like prose imported from a CVE record, and its logins into credit handles confirmed at GitHub like hand-entered ones (`import.ex`, `resolve_credited_user.ex`) |
| `GitHubManualRequest.complete` (`/api/github/manual/:id/result`) | the posted JSON, GitHub's answer as the command relays it | data + size | **Yes — whoever holds the request's one-time token** (§4), on the POC's attestation that it is GitHub's answer; nothing reads it again from GitHub | JSON only, bounded by the endpoint parser like every request body. Accepted only as an advisory whose `html_url` names the request's repository and, where the request names one, its GHSA id. Then stored whole on the case's link as the POC, as a read from GitHub is, and on a pull its fields taken onto the case through the case's own actions. It reaches the same diff and the same sanitizing sinks of §6a as an advisory Varsel read itself (`answer_names_request.ex`, `record_answer.ex`, `store_advisory.ex`, `pull.ex`) |
| `VersionEvent` | `commit_sha` | data | Yes — POC / assigned supporter | Regex-constrained to hex SHA before git use (`affected_package.ex`) |
| `CveRecord.request_publish` / `update` | `cve_json` (CNA container) | data | POC only | Validated (`ValidCveRecord`, cvelint, schema) then pushed to MITRE |
| `CveValidation.validate*` | `cve_json` | data + size | **Yes — any authenticated user** | **cvelint subprocess** (piped to stdin; argv, not shell) and **hex.pm lookups** keyed on package names taken from the JSON. The record size, the subprocess run time and the number of lookups are each capped (§8). No policy authorizer on this resource; the login gate is the control (§4) |
| `Case.cna_override` | RFC 7396 merge patch on rendered container | data | POC / assigned supporter | Applied as last render step; can override any rendered field (`case.ex`) |
| GitHub OAuth | `user_info` (sub, preferred_username, name, email) | data | IdP-supplied, verified by GitHub | Stored as `github_id/handle/name/email`; `handle` later in a client-side `img`/link |
| Hex.pm OAuth | `user_info` (username as `sub`, email) | data | IdP-supplied by Hex.pm | Identity keyed on the **username**, since Hex.pm exposes no numeric id and offers no way to rename an account (§7). Email is opt-in-public there, so it is usually absent and is never used to match an account |
| Account linking | `:strategy` path segment; `linking_from_user_id` **from the session** | data | Any authenticated user | Names the account by id from the signed session, not from `current_user`. Linking an identity another account already owns is refused (`resolve_oauth_identity.ex`) |
| `/oauth/authorize` | URL-shaped `client_id` (Client ID Metadata Document) | resource name | **Yes — anonymous** | One outbound https GET per authorization request, then an upserted client row keyed on the URL. The fetcher rejects any host that resolves to a non-public address, pins the connection to the checked address, refuses redirects, and caps the body at 5 KiB and each phase at 5 s (`AshAuthentication.Oauth2Server.CIMD.ReqFetcher`, §6b). A row last used more than 30 days ago is expunged. A row that was never used is not (the library's `expunge_expired` action) |
| `POST /oauth/register` (dynamic client registration) | `client_name`, `redirect_uris` | data | **Yes — anonymous** | A stored client row, length-bound and capped at 10 redirect URIs (§8). The consent screen shows the name and the redirect URI, HTML-escaped (§6a). The redirect URI receives the authorization code, so it must be `https`, or `http` on a loopback host, and an authorization request must name a registered one. A registered row does not expire (`ClientMetadata`, `oauth_client.ex`) |
| Sign-in pages (`/sign-in`, `/register`, `/reset`, `/auth/*`) | `return_to` query param | resource name | **Yes — anonymous**; anyone can hand a victim a crafted sign-in link | Parked in the session, spent as a `redirect` target after sign-in. Constrained to a same-site absolute **path** (`P-RETURN`); a value that fails is dropped, not rewritten (`return_path.ex`) |
| MCP/GraphQL tool args | per tool | data | audience- and scope-gated bearer (mcp/gql) + role policy | Same Ash actions as above; no separate trust level |

**No caller supplies executable code.** No public action takes a callback,
template, or expression parameter, and there is no dynamic code loading (§2).
The `cna_override` merge patch is the closest thing to a caller-supplied
program, and it is declarative data applied to a JSON document.

**Persisted state as input.** Varsel reads back only its own PostgreSQL rows
(guarded by policies) and its in-memory caches. It does **not** deserialize an
on-disk project file, session blob, or user-writable data directory on
startup, so the "opening a file executes code" class does not apply. The one
externally-fetched artifact re-read across runs is the CWE/CAPEC catalog and
the OTP versions table — all from fixed MITRE/GitHub hosts (§4/§5), not
attacker-writable.

**Size / rate.** `report_json` is free-form JSON from any authenticated user,
capped at a configurable serialized size by the `ReportJsonSize` validation —
a single oversized payload is rejected. Submission *rate* is bounded for the
least trusted reporters only: a role-less user gets a daily allowance
(`P-INTAKE`). Users holding a CNA role, and every other endpoint, remain
unbounded in-app (§3). Git derivation fetches an entire commit
graph (`tree:0`, no blobs) from `repo_url`. The filter is a request that a
host can ignore, so the server's time and memory bounds are what hold. Every
one of these bounds is
listed with its current value in §8. (`report_json_size.ex`, `git_repo.ex`)

### Contract dimensions

One row per dimension a report might turn on, so that a finding about
atomicity, concurrency or exhaustion routes to the claim that owns it rather
than to `MODEL-GAP`. The dimensions that dominate C and Java models collapse
into the first row: the runtime answers them.

| Dimension | Status | Boundary / conditions | Owned by |
| --- | --- | --- | --- |
| Memory bounds, numeric limits, reference lifecycle, cyclic topology, callback execution, untrusted deserialization | **N/A** | Memory-safe runtime; no caller-supplied code (§6); nothing deserializes an untrusted object graph. Inputs are JSON and typed action arguments. | §5, §6 |
| Failure atomicity — database writes | **claimed** | An action commits or rolls back whole, hooks included. A write bound to a row the database has moved past is refused, not merged. | `P-EDIT-STATE` |
| Failure atomicity — outbound effects | **disclaimed** | Nothing rolls back a publish MITRE accepted, a mail the relay took, or a fetch that already connected. Retries may repeat them. | §9 |
| Concurrency — editorial writes | **claimed** | Concurrent edits to the three state-machine resources serialize through an optimistic lock; the loser is refused. | `P-EDIT-STATE` |
| Concurrency — derivation | **claimed** | One GenServer per `repo_url`, so a slow or hostile repository occupies only its own process. | §5 |
| Concurrency — credential withdrawal | **claimed** | A socket or LiveView holds the actor it resolved at connect/mount; revoking the credential closes the connection rather than letting it act on. | §4, `P-SESSIONS` |
| Resource use — per operation | **claimed** | Each derivation, report and subprocess call carries a hard bound. | `P-BOUNDS` |
| Resource use — aggregate volume | **out of scope** | Resisting volume-based DoS is not a goal (§3). Nothing bounds how many operations an actor starts, how many rows they create, or how much outbound traffic they drive. One exception: report submission below a CNA role. | §3, §9 |
| Rate-limit accuracy | **disclaimed** | The one in-app limit counts in ETS replicated across the cluster over PubSub: it resets on restart, and asynchronous replication lets concurrent hits on different nodes race past the cap. An abuse mitigation, not a guarantee. | `P-INTAKE` |

**Postconditions on failure.** A validation, policy or state-machine refusal
leaves the row untouched, and a failure partway through a multi-step action
rolls the whole action back. The exception is the outbound-effects row above:
what already left the machine stays gone.

### 6a. Outputs and expected sinks

**Taint.** Varsel is not a passthrough parser: most of what it serves is its
own structured data, built from typed columns. Free-form prose is the
exception, and it is exactly as trustworthy as whoever last wrote it.

For a record in our own CNA container that is normally a POC or assignee. But
**MITRE holds write access to the container too**, and the daily
`import_from_mitre` sweep upserts published records back over ours. It rarely
happens, and the model does not lean on that: prose read back from a published
record — `supportingMedia` HTML especially — is treated as content we did not
necessarily author, and sanitized on that basis (`P-RENDER`). A finding that
imported prose rendered unsanitized is `VALID`; a finding that MITRE *could
alter* a record is `OUT-OF-MODEL: adversary-not-in-scope` (§7), since MITRE is
a trusted integration partner.

The record of an **upstream CVE** also carries the container of another CNA,
which neither Varsel nor MITRE wrote. A finding that its text renders
unescaped or unsanitized is `VALID`.

A comment that the poll reads from a linked GitHub advisory is in the same
class: its author is whoever may comment there.

| Output | Expected sink | Sink-safe? | If not, caller must |
| --- | --- | --- | --- |
| Case markdown → on-site HTML (`Markdown.to_display_html`, and `to_comment_html` for a comment) | Browser HTML | **Yes** — rendered `unsafe: true` then run through the `sanitize` (ammonia) allow-list, so scripts/handlers/dangerous URLs are stripped while safe author HTML survives. An author's `style` does not survive, and a `class` survives only where the app's own renderer emits it on that tag: the highlighter's classes, and the mention chip in a comment. A comment's mention chips are built, name escaped, before that pass (`markdown.ex`) | — (sanitized) |
| Case markdown → `supportingMedia` text/html in published CVE (`Markdown.to_html`) | MITRE + downstream CVE consumers | Yes — same sanitized Comrak output | — |
| CVE record prose → on-site HTML (`cve_view.ex` `prose/1`) | Browser HTML | **Yes** — `markdown/1` sanitizes its output; a `supportingMedia` HTML value (may be MITRE-imported) is run through `MDExNative.Ammonia.safe_html/1` before render (`cve_view.ex`) | — (sanitized) |
| Code blocks: report payloads, proposal values and rendered CVE JSON (`code_block/1`) | Browser HTML | **Yes** — the highlighter (`lumis`) escapes its input. This output goes to `raw/1` without the ammonia pass (`core_components.ex`) | — |
| An upstream CNA's title and summary → the CVE page (`upstream_cve_notice/1`) | Browser HTML | **Yes** — HEEx text interpolation, so markup renders inert; no `raw/1` (`cve_view.ex`) | — |
| CVE record text, our container's and an upstream CNA's title and summary → the page's schema.org JSON-LD (`StructuredData`) | A `<script type="application/ld+json">` in the page head, read by search engines | **Yes** — JSON-encoded, then `Phoenix.HTML.json_escape/1` writes `<`, `>` and `&` as JSON escapes, so no value can end the element. The type is a data block, which browsers do not execute (`structured_data.ex`) | — |
| CVE JSON / OSV JSON | Machine consumers, cross-origin | N/A (data) — CORP dropped deliberately for these (`public_resource.ex`) | — |
| Atom/RSS feeds | Feed readers, cross-origin | **Yes** — built as an XML tree and encoded (`Saxy`), never concatenated, so every value is escaped as text or as an attribute by construction. Links are `~p` routes resolved against the endpoint, so they name the configured host and the request's `Host` never reaches the document (`feed_controller.ex`) | — |
| Sitemap XML | Crawlers | **Yes** — same as the feeds: an XML tree, encoded (`Saxy`). The host is the configured `Endpoint.url()`, not the request's (`sitemap_controller.ex`) | — |
| `avatar_url` on a user | Browser `img` | Public field, deliberately. With a linked GitHub account it is that account's picture; otherwise a Gravatar URL keyed on the MD5 of `notification_email`, which lets anyone who can read the row test a guess at that address (§9) (`user.ex`) | — |
| Notification emails (immediate + digest) | Mail client: a text part and an HTML part | Yes — fixed headers, and **content-free**: each carries only the event kind and a link to the authenticated console, never case or report content, since email offers no encryption we can rely on end to end. The HTML part interpolates through `Phoenix.HTML.Engine`, so every value is escaped before MJML compiles it (`emails.ex`, `emails/*.mjml.eex`) | — |
| Case invite email | Mail client of a person with no account: a text part and an HTML part | Yes — same shape and escaping: the provider handle the invite names and a sign-in link, no case content and no inviter (`emails.ex`) | — |
| Published CNA container → MITRE API | MITRE (trusted) | JSON body; MITRE is trusted sink | — |
| Case fields → the linked GitHub advisory (`GitHubAdvisoryLink.push`), or a new private report or draft advisory on a repository (`Case.report_to_github`) | GitHub, as the acting user or as the App | JSON body of typed fields and the advisory description rendered from the case's own sections as markdown (`export.ex`). Written under the caller-first rule (§5) (`push.ex`, `report_to_github.ex`, `credentials.ex`, `advisories.ex`) | — |
| A case comment → the comments on the linked GitHub advisory (`Comment.post` with `cross_post`) | GitHub, as the acting user or as the App | JSON body of the comment's own markdown, which its author asked to send: the cross-post is off unless they tick it. Written under the caller-first rule (§5), and a write GitHub attributes to the App names the author in a footer. Every body carries the case's address. A refusal from GitHub refuses the whole post, so the case holds no comment the advisory does not. A mention goes out as the bold name it carries, so the copy @-mentions no one on GitHub (`cross_post_to_github.ex`, `credentials.ex`, `advisories.ex`, `mentions.ex`) | — |
| The `gh` command of a manual GitHub request (`gh_command/3`), and its request body (`/api/github/manual/:id/request`) | A POC's shell, then GitHub as the POC's own GitHub account | **Yes** — the command interpolates only the configured endpoint URL, the request's UUID, a JWT of URL-safe Base64 segments, an API path whose owner and repository are refused unless they match GitHub's name characters and whose GHSA id is refused unless it parses as one, and, to add a collaborator, a login refused unless it matches GitHub's login characters (`build_request.ex`, `advisory_components.ex`). The body is the one the automatic push or report builds (`export.ex`, `report_to_github.ex`), or, to add a collaborator, GitHub's own collaborator list with that login added | — |

Every markdown/HTML render sink sanitizes (ammonia allow-list) before `raw/1`,
so injected script/handlers are stripped at the source. `code_block/1` is the
one `raw/1` sink outside that pass, and it rests on the highlighter's
escaping. The app-wide
**strict CSP** (`default-src 'none'`, `script-src 'self'` with per-request
nonce, **no `unsafe-inline`/`unsafe-eval`**) is a second, independent layer:
even a sanitizer bypass would need an inline `<script>`/event handler the
browser refuses. (`config.exs`) A prod build carries the strict policy on
every route but one. The OAuth consent screen is rendered by the library,
which replaces the header with `frame-ancestors 'none'` and HTML-escapes each
value it shows (`ConsentRouter`, `ConsentView`). The relaxation for the
`/dev/*` dashboards lives in `VarselWeb.DevRouter`, which is not compiled
(§5a).

### 6b. Delegated and inherited surface

**Policy: a vulnerability in a dependency is the dependency's vulnerability.**
Varsel does not re-export any dependency's API as its own security surface, so
a bug inside a linked, vendored, or shelled-out-to dependency is reported
upstream and fixed here by **updating the dependency once a fix is
released** — nothing more. There is no per-dependency ownership adjudication
to make. Patch status, pinning, and provenance are **build hygiene, out of
scope**.

**Using one wrongly is still ours.** The rule above covers a dependency
failing *its own* contract while Varsel used it as documented. A finding that
Varsel feeds a dependency something its documentation says not to — or skips a
check that documentation requires — is **in model**, and the fix is here
rather than upstream.

For orientation only, the dependencies that receive attacker-influenced input
(so an upstream bug is actually *reachable* through Varsel, rather than dead
code) are `exgit` (git data from a case's `repo_url`), `mdex` (author markdown
/ CVE prose), `lumis` (the text of a fenced code block, parsed by the
tree-sitter WASM grammar the fence's language names, among the configured
few), and `cvelint` together with `exile`, which carries the record to it:
any authenticated caller can hand `validate_cve_record*` an arbitrary
`cve_json` (§4), and `ash_authentication_oauth2_server` together with `req`,
which fetch the metadata document at whatever URL an anonymous caller
presents as a CIMD `client_id` (§6). `saxy` is fed only trusted or fixed-host
data, so its surface is not attacker-reachable. This list informs
prioritization of a dependency bump; it does not change the disposition.

---

## 7. Adversary model

**In scope:**

| Actor | Holds | Does not hold | Assumed to try |
| --- | --- | --- | --- |
| **Anonymous internet client.** The primary adversary for the read surface and the auth surface. | Sends arbitrary HTTP to every public route, attempts auth, reads published data, registers an OAuth client. | Any non-public read. Any other write. | Reading unpublished records. Reaching a non-public address through the CIMD fetch. Redirecting a victim after sign-in. |
| **Authenticated user (no CNA role).** The primary adversary for report intake and the token/OAuth surface. | Everything the anonymous client can do. Submits vulnerability reports (arbitrary `report_json`) and manages their own API keys. | A role. A case that no assignment or list of theirs covers. | Privilege escalation to supporter/POC, reading other users' data (reports, cases, PII), forging another reporter's identity, storing more than the report bounds allow. |
| **Malicious / compromised supporter.** A CNA collaborator. | Opens cases. On assigned cases edits content, including `repo_url` to drive server-side git egress (§4), resolves proposals, reopens, and takes a CVE ID. | A case they are not assigned to. A way to promote or assign themselves. A named or withheld CVE ID. | Reaching cases they are *not* assigned to, self-promotion, self-assignment, taking a named or withheld CVE ID rather than the next free one, and abusing `repo_url` for SSRF-style egress. |
| **Malicious / compromised assigned collaborator.** An authenticated user with **no role** whom someone has assigned to a case, or a POC has subscribed to a pre-disclosure list that holds it. The intended shape for an outside reporter or vendor contact. | Reads that case, proposes changes to it, comments and reacts. | A direct write to the case. The resolution of a proposal. Any other case. | Writing to the case directly rather than proposing, resolving their own proposal, and reaching any other case. |
| **Byzantine OAuth client (MCP/GraphQL).** A registered OAuth 2.1 client (DCR and CIMD are enabled). | Presents a bearer token, bounded by the token's resource and scope (`mcp` vs `gql`, enforced per surface) and the underlying user's role. | The other surface. More than the user's role. | Using a token minted for one surface on another (`P-OAUTH-AUD`), or exceeding the user's role (Ash policies). |
| **Whoever controls a repository a case names.** A POC or assignee chooses the `repo_url`. The *contents* at that URL belong to whoever runs it, who need not hold a role here. | The repository contents that derivation reads. | The choice of *which* host is reached. That stays a POC/assignee action (§4). | Exhausting the deriving node with a hostile commit graph (bounded per derivation, §8), feeding `exgit` malformed git data (§6b), or moving release tags to change the affected versions a case derives. |
| **Whoever may comment on a linked GitHub advisory.** They need no account here. | The content of a comment that the poll stores on the case. | Anything beyond that comment. | Markup injection into the case page, or misleading the case's readers. |

**Explicitly out of scope:**

- **A POC.** Trusted CNA operator; being a POC *is* the top of the trust
  model. A malicious POC has already won (they can publish to MITRE directly).
- **Anyone who controls the MITRE API, the GitHub or Hex.pm IdP, or the SMTP
  relay.** These are trusted integration partners; compromising them is out of
  layer. Two consequences follow, and both are load-bearing:
  - **A provider's `sub` is the account key.** For Hex.pm that subject is the
    **username**: Hex.pm exposes no numeric id, and offers no way to rename an
    account, so the username is the stable identifier available. Should
    Hex.pm ever add renaming, or re-issue a deleted account's name, the
    identity row would silently re-point and whoever took the name would sign
    in as the original account — the app cannot detect that on its own. This
    is a property of the provider we rely on, so a report resting on it is
    escalated rather than closed.
  - **Email never selects an account.** Neither provider's address is trusted
    as verified, so an address is only ever a notification target — and only
    while a linked identity still reports it. An identity change (a provider
    reporting a new address, or an unlink) that leaves the chosen address
    unattested re-points it to an address a remaining identity reports, or
    clears it; a stale address never keeps receiving mail, and never squats on
    the uniqueness that would block the account that legitimately holds it
    next (`reconcile_user_notification_email.ex`).
- **An attacker with database, host or private-network access.** Beneath the
  app's boundary (§3).
- **A holder of a hex.pm intake signing key.** The key set is trusted
  absolutely (§10 item 10).
- **A network attacker without TLS-break capability.** TLS is assumed intact
  (terminated at the edge).

There is **no plugin author** actor (no plugin surface) and **no co-tenant**
actor (single-tenant); both are N/A rather than in/out.

---

## 8. Security properties the project provides

Stated as a delta from the BEAM/Ash baseline (memory safety, type checking,
and default-deny authorization are runtime/framework-provided and not
restated as Varsel claims). Every property below is claimed for a **default
build** (`MIX_ENV=prod`) — a build that ships the mock login (§5a) provides
none of the authorization properties, by construction rather than by defect.

1. **`P-AUTHZ`. Role-scoped authorization on every resource.**
   Every action on a resource with an authorizer is policy-gated, and §4
   names the two kinds of resource without one; the caller roles in §2 hold.
   Nothing
   runs with `authorize?: false`: outside `test/` and `dev/` the flag is
   banned by the `AshCredo.Check.Warning.AuthorizeFalse` credo check
   (`.credo.exs`), and app code carries no use of it. Internal operations
   run as the `Varsel.Service` actors the policies name (§4). Internal
   system operations that legitimately bypass the actor's policy do so through
   a bypass the actor cannot reach — the `AshObanInteraction` bypass for Oban
   jobs (a caller cannot forge the `ash_oban?` context) or an `accessing_from`
   policy for rows only ever written as an expression of their owning
   resource's relationship. The internal writer stamps that provenance in the
   changeset context, which no caller-supplied input reaches — the catalog
   join tables and the notification-email reconcile authorize this way, and
   carry no Oban bypass at all. Three more mechanisms admit a system or a
   code path. The AshAuthentication bypass covers the library's own calls on
   the account, token and OAuth resources. A `signal_in` check admits the
   listener of a named signal, which runs as the actor of the action that
   emitted it. A stamp in the private changeset context, next to an actor
   rule, admits one nested step of an action that the actor may run.
   - *Violation symptom:* an actor performs an action, or reads a row/field,
     §2 forbids (e.g. a supporter approves a case, an anonymous
     client reads a `draft` CVE, a non-POC reads another user's email).
   - *Tier:* `security-critical` (auth bypass / privilege escalation for
     writes and lifecycle, information disclosure for cross-actor reads).
   - (all `policies do` blocks)

2. **`P-PUBLISH`. Publish authority is POC-only and cannot be reached below POC.**
   Only a POC can move a CVE toward MITRE (`request_publish`, `update`,
   `reject`), publish the enrichment of an upstream CVE
   (`publish_enrichment`), or move a case toward publication (`approve`,
   `publish`). Only a POC can push a fresh render of a published case
   (`republish`). It stays `:published` and skips review, so a POC can
   update the published record without a new approval. The Oban worker
   actions that actually call MITRE (`:publish`, `:push_update`,
   `mark_published`) are reachable *only* through the AshOban bypass — never
   from a request.
   - *Violation symptom:* a non-POC causes a write to MITRE or publishes an
     enrichment, or an un-approved case reaches `publishing`.
   - *Tier:* `security-critical`.
   - (`cve_record.ex`, `case.ex`)

3. **`P-CVE-ID`. A CVE ID is taken once, and only while the case can still use it.**
   `assign_cve_id` refuses a case that already holds an ID and one that is
   published or closed, so a reserved identifier cannot be silently consumed
   by a case that has no further use for it. The rule is an action validation
   rather than a precondition inside the change that performs the assignment,
   which is what makes it hold for every caller — the console, GraphQL, MCP —
   and not only the one that happens to hide the button *(maintainer,
   2026-07)*.
   The assignment also binds to the current row: the reservation's transition
   and the case link commit or roll back as one transaction, and a write from
   a stale copy of the case fails (§4) without consuming the reservation — a
   reserved ID cannot be orphaned out of the pool by a lost race.
   The reverse holds too: closing a case returns its drafted ID to the pool
   unless the POC rejects it, and a POC returns a drafted ID by hand only
   when no case holds it.
   - *Violation symptom:* a reserved ID is attached to a published or closed
     case, a second ID replaces one already assigned, a failed assignment
     leaves a reservation outside the pool, or an open case loses its ID to
     the pool.
   - *Tier:* `correctness-only` (identifier waste and a misleading record,
     not a disclosure).
   - (`case.ex`, `cve_id_assignable.ex`, `assign_cve_record.ex`,
     `cve_record.ex`, `handle_cve_record_on_close.ex`)

4. **`P-USER-PII`. Field-level PII redaction on `User`.**
   A non-POC who reaches a `User` row through a permitted relationship sees
   the attribution fields — `:name`, `:github_username`, `:hex_username`,
   `:display_name`, `:avatar_url`, `:credit_name`, `:credit_organization`
   and `:credit_display_name`; `:notification_email`, `:identity_emails`,
   `:role` and the notification settings are POC-or-self. Usernames, the picture and the credit the user
   asked for are public attribution (a credit renders them), the addresses
   and the role are not. Note the avatar can confirm a *guessed* address for
   an account with no linked GitHub, which is accepted (§9). This is the
   second of two
   layers: the row-level read policy already removes users the actor may not
   see, so a non-POC listing users directly gets an empty result rather than
   redacted rows.
   - *Violation symptom:* a non-POC reads another user's address or role.
   - *Tier:* `security-critical`.
   - (`user.ex`)

5. **`P-CASE-ACCESS`. Case content is confined to the people on the case, and writing it
   additionally needs a role.**
   Reading a case and all its child rows requires POC, a `CaseAssignment` for
   that case, or a subscription to a pre-disclosure list that holds it.
   *Editing* it requires POC or a supporter who is assigned — a user with no
   role, and anyone who sees the case only through a list, may propose,
   comment and react but never write directly, and never resolve a proposal.
   Only a POC creates a list or a subscription, puts a case on a list, or
   writes a selector list's patterns. Only a POC or a supporter assigned to
   the case adds a person to it. Intake is the other way onto a case: a
   report's submitter is assigned to the case it opens, and the people that
   hex.pm names on a report get access to that case. So no one grants
   themselves any of these rights on a case that exists.
   - *Violation symptom:* a supporter reads or edits a case they are neither
     assigned to nor subscribed to through a list; a role-less user or a list
     subscriber edits a case, accepts a proposal, or gains access to a case
     no assignment or list of theirs covers.
   - *Tier:* `security-critical` (unpublished advisory content is embargoed).
   - (`case.ex`, `case_assignment.ex`, `proposal.ex`, `predisclosure/`)

6. **`P-OAUTH-AUD`. OAuth separation between surfaces.**
   MCP and GraphQL are two protected resources (RFC 8707), `<host>/mcp` and
   `<host>/gql`. Each scope belongs to one resource, so the server issues no
   grant that spans both. An access token names its resource in `aud`. A
   surface refuses a token for the other resource with `401`, and a token
   without its scope (`mcp` or `gql`) with `403 insufficient_scope`. The
   websocket `/ws/gql` applies both checks too (§4). API keys are first-party
   credentials and carry the user's own authority, so these checks apply to
   delegated grants alone. A session token is not accepted as a bearer on
   `/gql`, `/ws/gql` or `/mcp`. A token never exceeds the underlying user's role.
   - *Violation symptom:* a token issued for one surface is accepted on the
     other, or one grant covers both surfaces.
   - *Tier:* `security-critical`.
   - (`oauth2_server.ex`, `oauth_bearer_auth.ex`, `graphql_socket.ex`)

7. **`P-SECRETS`. API keys and tokens stored hashed / redacted.**
   Only a SHA-256 hash of an API key is persisted; the plaintext is shown
   once. Token `jti` and key hashes are `sensitive?`; error redaction is on
   (`redact_sensitive_values_in_errors?: true`). Phoenix filters a logged
   parameter whose name contains `password`, `token`, `api_key`, `secret`,
   `code` or `assertion`. One part of the log is outside this property: the
   crash report that the runtime writes for a failed process can carry the
   argument values of the failing call.
   - *Violation symptom:* a recoverable key/secret appears in the DB, a log,
     or an error response.
   - *Tier:* `security-critical`.
   - (`api_key.ex`, `token.ex`, `config.exs`)

8. **`P-SESSIONS`. A user sees and ends their own sessions, and only their own.**
   `/settings/account` lists the account's unexpired sign-in tokens and
   revokes them individually or all but the current one. The `:list_sessions`
   policy compares the requested subject to the actor's id, so a POC reaches
   another user's sessions no more than a stranger does. Revocation flips the
   stored row's purpose, which the session lookup then rejects. The session
   making the request is shown but never revocable, hand-made events
   included.
   **Where this one is enforced is the exception to §4.** Revocation runs
   through AshAuthentication's own token action, which takes a `jti` and
   revokes it; on `Token` only the AshAuthentication bypass matches that
   action, so no policy narrows it. What scopes it to the caller is the
   account page, which refuses any `jti` absent from the strictly-scoped list
   it just read. Five places revoke, and none takes a `jti` from a caller
   unchecked: the account page (checked as above), sign-out (the jti of the
   session making the request), account deletion and account merge (every
   token of the account that goes away; only an operator at the release
   console merges accounts), and the manual GitHub request's answer step (the
   request's own one-time token, §4).
   None is exposed over GraphQL, MCP or the JSON API. So a triager checking
   this property reads those call sites rather than a policy, and any *new*
   caller of `revoke_jti` would have to bring its own check.
   Signing out revokes the token rather than only clearing the cookie.
   **Revoking also closes the LiveViews that token opened.** A mounted
   LiveView holds the actor it resolved at mount and would keep acting as it
   until the page navigated or reconnected, so revocation broadcasts a
   disconnect to the socket named after the token, and the socket closes. This
   covers every caller that revokes a session token.
   Each row records the user agent and IP it was created from — **personal
   data**, readable by its owner alone. The row is kept until the token
   expires and the expunger deletes it. An account deletion revokes the
   account's tokens and does not delete their rows sooner. The audit trail
   (§4) does not record these details. The user agent is a client string
   and claims nothing verifiable. The address is resolved from
   `x-forwarded-for` only when the peer is a trusted proxy
   (`VarselWeb.Plugs.ClientIp`); a caller reaching the endpoint directly is
   recorded by its own address, whatever it puts in the header. `RemoteIp`
   alone would not do this — it classifies the forwarded addresses and never
   the peer.
   - *Violation symptom:* one user lists or revokes another's sessions; a
     revoked token still authenticates; a LiveView open under a revoked token
     keeps acting for it; sign-in details readable by anyone but their owner.
   - *Tier:* `security-critical` (session-fixation-adjacent / PII disclosure).
   - (`token.ex`, `auth_controller.ex`, `revoke_tokens.ex`,
     `sign_in_details.ex`, `record_sign_in_details.ex`, `client_ip.ex`,
     `account_settings_live.ex`)

9. **`P-RENDER`. Stored-content rendering is sanitized before display.**
   Every markdown/HTML render sink — case/report markdown
   (`Markdown.to_html`/`to_display_html`), CVE-record prose
   (`cve_view.ex` `markdown/1`), and imported `supportingMedia` HTML
   (`MDExNative.Ammonia.safe_html/1`) — passes through the ammonia allow-list
   before `raw/1`, stripping scripts, event handlers, dangerous URLs and
   author-supplied `class` and `style` while keeping safe author HTML. The
   strict app-wide CSP
   (`script-src 'self'`, no `unsafe-inline`) is an independent second layer.
   One `raw/1` sink is outside that pass: `code_block/1`, whose highlighter
   escapes its input (§6a).
   - *Violation symptom:* stored XSS — content executes script in a viewer's
     session — or stored content draws its own layout over the page.
   - *Tier:* `security-critical`.
   - (`markdown.ex`, `cve_view.ex`, `config.exs`)

   **`P-XML`. The XML surfaces are structurally safe.** The Atom and RSS feeds and the
   sitemap are built as an XML tree and handed to an encoder (`Saxy`); no
   markup is concatenated anywhere in them. Every value lands as a text node
   or an attribute and is escaped by construction, so neither an advisory
   title nor a summary can close a tag or open an attribute. Their links are
   `~p` routes resolved against the endpoint, so nothing from the request
   reaches either document.
   - *Violation symptom:* a value from a record or a request appears as
     markup in a feed or the sitemap, or either document fails to parse.
   - *Tier:* `security-critical` (XML injection into a syndicated document).
   - (`feed_controller.ex`, `sitemap_controller.ex`)

10. **`P-INTAKE`. Report intake is size-bounded, and rate-bounded below any CNA role.**
   `report_json` is capped at a configurable serialized size; an oversized
   payload is rejected before persistence. A reporter with **no role**
   (`role == nil` — what every fresh sign-up is) additionally gets a daily
   submission allowance, counted per user (both values in the resource-bound
   table below).
   The size cap sits on the report's only create, `:intake`, which both
   intake actions on `Varsel.Cases.Case` reach. The rate limit sits on
   `:submit_report` itself, so the form, GraphQL and MCP all draw from the
   same budget, and `:submit_from_github_advisory` draws from it too; POCs
   and supporters are deliberately exempt. The counter is ETS (`Varsel.Hammer`), replicated across the cluster
   over PubSub: it resets on restart/deploy, and because replication is
   asynchronous, concurrent hits on different nodes can each be allowed before
   the other's broadcast lands.
   The rate cap is an **abuse mitigation, not a guarantee**: what is claimed
   is that the size check runs on every path into report intake and the rate
   check on both paths open to a user, not that the counter is exact. The
   hex.pm path has no rate check. A submission slipping past the cap — after a restart
   cleared the counters, or by racing two nodes — is not by itself a
   vulnerability, and report volume as a route to denial of service is out of
   scope entirely (§3).
   - *Violation symptom:* an oversized `report_json` is persisted, or a
     role-less reporter submits past the cap by a route that skips it — a
     surface reaching report intake without the checks, not a counter reset.
   - *Tier:* `security-critical` (storage).
   - (`report_json_size.ex`, `rate_limit_reports.ex`, `hammer.ex`)

11. **`P-CONTACT`. Contact details a report names are visible to POCs only.**
   A report opens a case, and the people it names are on it from the start.
   Everyone on the case sees the others' names and provider handles, as on
   any case. A case invite's `email` is a POC-only field: anyone else on the
   case reads the invite and its email status, never the address. A case
   that closes or merges before acceptance withdraws its invites, and their
   addresses with them.
   Only the sending system's own actor names people at intake. A reporter who
   could name them would grant case access by submitting.
   - *Violation symptom:* a non-POC reads a `case_invites.email` value, or a
     caller names people through `:submit_report`.
   - *Tier:* `security-critical` (third-party PII disclosure).
   - (`case_invite.ex`, `take_report.ex`)

12. **`P-BROWSER`. CSRF / clickjacking / cross-origin hardening on the browser surface.**
   `protect_from_forgery` on browser pipelines; `x-frame-options: DENY` +
   `frame-ancestors 'none'`; `permissions-policy`, COOP `same-origin`, CORP
   `same-site` (dropped only for the public JSON/feed data by design).
   - *Violation symptom:* a cross-site POST is accepted, the app is framed,
     or a private response is fetched cross-origin.
   - *Tier:* `security-critical`.
   - (`router.ex`, `security_headers.ex`, `public_resource.ex`)

13. **`P-EGRESS`. Git egress reaches only a public address, at the moment it connects.**
   A `repo_url` is constrained to `https://` and to a host that resolves
   publicly. The clone re-resolves immediately before connecting and **pins to
   what that lookup returned**, so there is no window between the check and the
   connection for DNS to answer differently. Redirects stay off, so there is no
   later hop to re-resolve. The incremental refresh a live derivation server
   can run fetches over the same transport its clone pinned, so it connects to
   the address that was checked — it never resolves on its own. Pinning does
   not weaken TLS: the hostname is still the name the certificate must match.
   An address that carries an IPv4 one inside it — IPv4-mapped,
   IPv4-compatible, 6to4, NAT64 — is judged by the address it carries, since
   those prefixes are globally routable while the address inside need not be.
   - *Violation symptom:* a clone connects to a loopback, RFC 1918, or other
     non-public address; or a pinned request accepts a certificate that does
     not match the named host.
   - *Tier:* `security-critical` (server-side request forgery).
   - *Bound:* the privilege to set `repo_url` is POC or assigned supporter
     (§4), and the host may still be any *public* one — that is deliberate
     (§9).
   - (`pinned_transport.ex`, `git_repo.ex`, `uri.ex`, `private_address.ex`)

14. **`P-NO-SHELL`. Nothing a caller supplies reaches a shell.** The only subprocess is
   `cvelint`, executed directly with a fixed argument list; the record itself
   is written to its stdin, so no caller-supplied value is ever interpreted by
   a shell or used to build a path.
   - *Violation symptom:* a caller-supplied string is interpreted by the
     shell, or reaches the subprocess as an argument rather than on stdin.
   - *Tier:* `security-critical` (command execution).
   - (`cvelint.ex`)

15. **`P-IDENTITY`. One provider cannot take over an account made with another.**
   An identity is matched on `(strategy, sub)` and never on an email address.
   A sign-in whose identity is unknown, but whose address another account's
   identity already reports, is **refused** rather than merged — and a
   database exclusion constraint enforces the same rule, so two concurrent
   callbacks cannot race past the check. During a link, an identity another
   account already owns is refused as well. The last provider on an account
   cannot be unlinked, since providers are the only way in.
   - *Violation symptom:* signing in with provider B lands in an account
     created with provider A, or a link moves an identity between accounts.
   - *Tier:* `security-critical` (account takeover).
   - *Bound:* this rests on the provider's `sub` being stable and
     non-reusable — for Hex.pm, on it offering no rename (§7).
   - (`resolve_oauth_identity.ex`, `user_identity.ex`)

16. **`P-EDIT-STATE`. Editorial state binds to the database row, not a caller's snapshot.**
   Case content may change only in `:submitted`, `:triage`, `:draft` and
   `:review`, or in `:approved` by a POC, and the freeze is a policy that reads the stored state — on the
   case and on every child row — so nothing past `:approved` changes without a
   reopen. The record rendered from that content is not frozen: a
   `republish` publishes the current render of unchanged content, and a
   change to the rendering code can change its substance, the affected
   versions included. Its only affordance sits beside the diff to the
   published record (`case_record_live.ex`).
   Every update on the three state-machine resources carries the optimistic
   lock described in §4, apart from the six `Case` updates that §4 names: a write from a snapshot the database has moved past
   is refused and rolls back whole, so no lifecycle decision or content edit
   can silently overwrite a newer row. Transitions validate against the
   stored row as well.
   - *Violation symptom:* a non-POC changes an approved case, content changes
     past `:approved` without a reopen, or a write from a stale snapshot lands
     over a newer row.
   - *Tier:* `security-critical` (integrity of the record behind a published
     advisory — review evidence and published content must not diverge).
   - *Bound:* enforcement is per-write against the current row. A child-row
     write racing the case's approval inside the same check-to-commit window
     (milliseconds, two legitimate collaborators) can still land after it;
     that residue is accepted.
   - (`case.ex`, the case child resources' freeze policies, `cve_record.ex`,
     `proposal.ex`)

17. **`P-IMPORT`. The scheduled MITRE import cannot overwrite local in-flight work.**
   The catalog sweep writes only rows that are absent locally or sit in
   `:reserved`, `:withheld` or `:published`; rows in `:draft`, `:publishing`,
   `:pending_update` or `:rejected` are never touched. The condition rides
   inside the database upsert itself, so it holds even against a row that
   enters a protected state mid-sweep. A queued local amendment therefore
   survives the sweep, and a wrongly re-`:published` row cannot falsely
   advance a case out of its publish handoff.
   `:withheld` is writable on purpose: the hold means the ID will be published
   by another system on the same MITRE pool, so an imported record is the
   expected end of it, not a clash. Nothing local is lost — a withheld row
   holds no editorial work.
   - *Violation symptom:* an import replaces the state or `cve_json` of a row
     in a protected state.
   - *Tier:* `security-critical` (silent loss of accepted editorial work).
   - (`cve_record.ex`)

18. **`P-RETURN`. Sign-in only ever returns to a path on this site.**
   A `?return_to=` on a sign-in page is parked in the session and spent as a
   redirect once the provider hands the user back. The value is attacker-set —
   anyone can send a crafted sign-in link — so it must be an absolute path
   under **both** specs that will read it: RFC 3986, which Elixir's `URI`
   implements, and the WHATWG URL standard, which the navigating browser
   implements. The two disagree about what names a host, so a value only
   counts as a path when neither can read an origin out of it. A value that
   fails is dropped rather than corrected, leaving the default `~p"/"`. Only
   the ways *in* may set it, so `/sign-out?return_to=` cannot. The OAuth
   consent flow is a second writer of the same session key: when it sends a
   caller to sign in, it parks the path and query of its own
   `/oauth/authorize` request (`ConsentRouter`).
   - *Violation symptom:* signing in redirects to another origin, or a header
     is split by a CR/LF in the value.
   - *Tier:* `security-critical` (open redirect — phishing and OAuth-flow abuse).
   - (`return_path.ex`, `sign_in_path.ex`, `auth_controller.ex`)

19. **`P-MAIL`. Email carries no case content, and a notification goes only to an attested address.**
   A notification email holds the event kind and a link to the authenticated
   console. An invite email holds the invited handle and a sign-in link. A
   user's notification address is one that a linked identity reports. An
   identity change that leaves it unattested moves it to an address a
   remaining identity reports, or clears it (§7).
   - *Violation symptom:* an email contains case or report content, or a
     notification goes to an address that no linked identity of the account
     reports.
   - *Tier:* `security-critical` (disclosure of embargoed content, or mail to
     a stranger).
   - (`emails.ex`, `reconcile_user_notification_email.ex`)

**`P-BOUNDS`. Resource bound — the one quantified line.** Each guardrail below bounds a
*single* operation. None bounds how many operations an actor starts, which is
disclaimed in §9. These are the current values, and they are tuning knobs: a
report turns on a bound being *absent or ineffective*, not on its exact
number.

| Guardrail | Bound |
| --- | --- |
| Derivation server, per clone, refresh or refetch | killed after 5 min |
| Derivation server, memory | killed past 512 MiB of heap and binaries |
| Derivation server, per repository | 900 s TTL |
| Commit-graph walk | 250k commits |
| Orphaned Oban jobs | `Lifeline` rescue at 30 min |
| `report_json` | 256 KiB, configurable |
| Report and advisory submissions, role-less user | 25 per 24 h, together |
| `cve_json` given to a validation action | 1 MiB |
| `cvelint` run | 2 s, and a 1 MiB report |
| hex.pm lookups, per validation | 20 package names, 5 s per request |
| Stored strings, lists and caller-written maps | a length, item-count or encoded-size constraint on each, enforced by the `UnboundedAttribute` credo check |

- *Violation symptom:* an operation outruns its bound, or a bound the table
  claims turns out to be absent.
- *Tier:* `security-critical` (DoS).
- *Threshold:* a single request that outruns its bound is a bug. Volume across
  many requests is not (§3).

### Worked routing examples

| Reported | Sink | Attacker needs | Routes to | Licensed by |
| --- | --- | --- | --- | --- |
| An anonymous client reads a CVE record that is still a draft | The CVE read action | Nothing | `VALID` | `P-AUTHZ` |
| A token issued for the MCP surface is accepted on `/gql` | `/gql` | An OAuth client with a user's MCP grant | `VALID` | `P-OAUTH-AUD` |
| The server fetches any public git host that a case names | `repo_url` | POC or assigned supporter | `BY-DESIGN: property-disclaimed` | `D-PUBLIC-HOST` |
| A staging build made with `MIX_ENV=dev` lets anyone sign in as a POC | Mock login | Nothing | `OUT-OF-MODEL: non-default-build` | §5a |

---

## 9. Security properties the project does *not* provide

- **`D-VOLUME`. No general rate limiting at the application layer.** Search queries
  (full-text `tsquery`), read endpoints, every write other than report
  submission below a CNA role, and report submission by roled users are not
  rate-limited in-app. Volume-based DoS is out of scope outright (§3); this
  bullet records the mechanism, and §3 is the disposition.
- **`D-OUTBOUND`. Outbound effects are not transactional.** `P-EDIT-STATE` binds *database*
  writes to the row they were read from, and a failed action rolls back whole.
  Nothing rolls back an effect that already left the machine. A publish that
  reached MITRE, a mail the relay accepted, and a git fetch that already
  connected all stand even when the surrounding transaction aborts. The
  publish workers retry (three attempts), so a retry after a partial failure
  can repeat a request MITRE already saw. Neither remote gives us a way to do
  better: the CVE Services API offers no idempotency key to make a repeated
  publish a no-op, and SMTP has no equivalent for a duplicate mail. This is
  accepted rather than pending. A report that a rolled-back publish still
  reached MITRE describes this, not a defect. (`cve_record.ex`,
  `mitre_cve_api.ex`)
- **`D-PUBLIC-HOST`. No allowlist on which public host `repo_url` may name.** `repo_url` is
  constrained to `https://` (rejecting exgit's `file://` local-file read and
  plaintext `http://`) and to a host that resolves to a public address —
  loopback, RFC 1918, link-local, unique-local, CGNAT and other special-use
  ranges are rejected, so a case editor cannot aim egress at an internal
  service — checked when the URL is saved and again when the clone connects
  (`P-EGRESS`). Beyond that the host is unrestricted on purpose, since a
  public self-hosted forge is a supported source: derivation will clone any
  public https host a POC/assignee names.
  Credentials in the URL (`https://user:token@host/…`) and non-standard ports
  are likewise accepted; the check is on the scheme and the resolved address,
  not the rest of the URL.
- **`D-AT-REST`. Stored content is not sanitized at rest.** `P-RENDER` sanitizes at each
  render sink, not on the way into the database. A consumer reading case
  markdown or `supportingMedia` HTML from the JSON API gets the author's
  original, and owns its own escaping (§10). Varsel's own pages are covered;
  a downstream renderer is not.
- **`D-AVATAR`. A user's identity is not treated as secret from other users.** Whoever can
  read a user row sees the display identity — name, provider usernames,
  avatar. Only the address, the linked-provider addresses and the role are
  POC-or-self. One consequence is deliberate rather than overlooked: an
  account with no linked GitHub gets a Gravatar avatar keyed on the MD5 of its
  notification address, so a viewer can test a guess at that address against
  it. It confirms a guess, it does not reveal an unknown address, and the
  people who can read a given row are the CNA collaborators already working
  the same cases. Serving the picture through the app would only move the
  hash into a redirect, and proxying it would put a fetch to a third party on
  every avatar — neither is worth it for that.
- **`D-TRAFFIC`. Nothing bounds how much outbound traffic a caller can drive.**
  The validation actions reach hex.pm, derivation reaches a case's
  `repo_url`, and an anonymous authorization request reaches its CIMD
  `client_id` URL; none is rate-limited in-app, so Varsel can be used to push
  volume at a third party. The per-call bounds (§8) limit a single request,
  not how many are made. Worth stating separately from §3 because the load
  lands on someone else: a third party seeing traffic from Varsel is reporting
  something real, even though the disposition here is the same.
- **`D-ROWS`. Nothing bounds how many rows a caller can create.** API keys and sessions
  have no per-user cap, and an anonymous caller creates OAuth client rows
  through registration; the §8 caps bound the *size* of what is stored, never
  the count (§3).
- **`D-OVERRIDE`. `cna_override` is an intentional escape hatch, not a validated surface.**
  A POC or an assigned supporter can override any rendered CNA field via a
  merge patch; correctness of the result is their responsibility.

**False friends — features that look like a security boundary but are not:**

- **`D-STAGING`. MITRE's staging endpoint (`cveawg-test`) is not a sandbox.** It is a
  shared, real remote system; a publish against it mutates a real record.
  The pipeline has no in-app dry-run, so no configured endpoint is a safe
  rehearsal target. (`mitre_cve_api.ex`)
- **`D-ROBOTS`. `TEST_DEPLOYMENT`'s `robots.txt`/noindex is an indexing hint, not access
  control.** It does not restrict who can read the instance — only whether
  crawlers should index it.
- **`D-CORP`. CORP being *dropped* on the JSON/feed endpoints is intentional openness,
  not a missing header.** Those responses are public data meant to be fetched
  cross-origin. (`public_resource.ex`)
- **`D-WS-LOGIN`. `/ws/gql` authenticating a connection is not the router doing it.** The
  socket enforces the login requirement in its own `connect/3`, not through
  the `:graphql` pipeline, which cannot run there (§4). A change to that
  pipeline does not change the socket.
- **`D-LINK`. The account-link confirmation is the provider's consent screen, not
  ours.** Starting a link redirects straight to the provider; there is no
  in-app confirmation step, and the existing session is not re-authenticated
  before a new sign-in path is added to the account. The marker naming the
  account also has no expiry: a link abandoned at the provider leaves it in
  the session, so the next sign-in in that browser is still treated as a link
  to the same account. It names the account by id, so it also works after the
  session that set it has expired or been revoked. It is cleared on both
  success and failure.
- **`D-HANDSHAKE`. A credential on `/ws/gql` is not hidden from the edge.** The API key or
  OAuth token travels in the connect params of the websocket handshake, which
  are part of the request URL. The application log filters them
  (`P-SECRETS`). The edge proxy in front of the app sees them.

**Well-known attack classes for this category, left to the caller/operator:**

- **DoS by request volume / large payloads** — out of scope (§3); defended at
  the platform edge, not here.
- **`D-OAUTH`. OAuth 2.1 / DCR / CIMD abuse** (open client registration, by dynamic
  registration or by a metadata-document URL) — a Byzantine client can
  register; scope + role enforcement bound what it can do, but registration
  itself is open by design to support AI/MCP client integration
  (`dcr_enabled?: true`, `cimd_enabled?: true`). (`oauth2_server.ex`)
  What a user's consent gives a client:
  - A scope covers a whole surface. A POC who consents to an MCP client hands
    it each MCP tool the POC may run, publishing and role changes included.
  - The consent is stored per client and scope. A later authorization for the
    same pair issues a code with no consent screen.
  - A user sees the clients that hold access for them on the account page,
    and revokes one there. That ends its refresh tokens, its consent and its
    pending codes for that user alone. `/gql`, `/mcp` and `/ws/gql` refuse an
    access token whose refresh-token chain is revoked, so the revoke takes
    effect on the client's next request, and it closes the GraphQL sockets
    that the chain opened. The same holds for a revoke at `/oauth/revoke` and
    for refresh-token reuse detection. An access token with no chain works
    until it expires: a client registered without the refresh grant gets
    such tokens.
  - An access token lives 1 hour and a refresh token 30 days. The token never
    exceeds the user's current role (`P-OAUTH-AUD`).

---

## 10. Downstream responsibilities

Varsel is a deployed service, so there is no library integrator. "Downstream"
means the **CNA operator/deployer**, and — for the last item only — anyone
**consuming the JSON API**.

1. **Set `TEST_DEPLOYMENT=false`** on the real production instance (defaults
   to `true`, which noindexes the site). (see §5a)
2. **Always build releases with `MIX_ENV=prod`** — it is the single control
   keeping the `/dev/*` tooling and the mock login out of the build (§5a).
   Any other env ships a full authentication bypass that lets an anonymous
   caller become a POC, plus the dashboards' relaxed CSP. Do not add the
   `dev/` directory to `elixirc_paths/1` for other environments, do not move
   those routes into `VarselWeb.Router`, and do not widen the `Mix.env/0`
   condition guarding the `mock` strategy on `Varsel.Accounts.User`. Verify on
   the built release: it must expose no `/dev/*` route and no
   `/auth/user/mock/*`.
3. **Terminate TLS at the edge and forward the scheme** — the app forces
   HTTPS + HSTS itself (`force_ssl`), but relies on the proxy setting a
   truthful `x-forwarded-proto`; a proxy that lets a client spoof it to
   `https` would defeat the redirect. `x-forwarded-for` is read on the same
   assumption, but only from a peer in the private ranges
   (`VarselWeb.Plugs.ClientIp`) — a deployment fronted from a public address
   must name it in that plug's `:proxies`, or every request will be recorded
   as coming from the proxy.
4. **Set `PHX_HOST` to the public host name.** Sockets, OAuth tokens and
   the hex.pm intake audience are checked against it (§5a).
5. **Run the machines as one cluster.** Set `DNS_CLUSTER_QUERY` and one
   `RELEASE_COOKIE` for all of them. Revocation disconnects, the report rate
   limit and the hex.pm replay check reach only the nodes in the cluster
   (§5).
6. **Keep every secret out of source and rotate on schedule**: the MITRE,
   GitHub, Hex.pm and SMTP credentials, `SECRET_KEY_BASE`,
   `TOKEN_SIGNING_SECRET`, `OAUTH2_SIGNING_SECRET` and `RELEASE_COOKIE`. All
   are environment secrets. `CLOAK_KEY` is one too, and it does not rotate
   without loss: the vault has one key and no retired key, so a new key makes
   the stored provider and installation tokens unreadable.
7. **Grant the POC role deliberately.** POC is full publish authority. The
   first one is granted from a shell on the release
   (`bin/promote-to-poc <user-id>`), so whoever holds that access decides who
   starts with it; every later role is granted by a POC in the app.
   (`release.ex`, `user.ex`)
8. **Treat `repo_url` on cases as a trusted-egress control:** only assign
   supporters to cases you trust to set outbound clone targets. The app keeps
   that egress on public addresses and pins each clone to the address it
   checked (`P-EGRESS`), but any *public* host is allowed by design — so
   restrict which ones at the network layer if that matters (§9).
9. **Do not publish from a non-production instance** expecting a sandbox —
   the test MITRE endpoint is real staging (§9).
10. **Pin `HEX_INTAKE_JWKS` to hex.pm's public keys, and nothing else.** The
   key set is the only thing separating a real submission from a forged one,
   and it is trusted absolutely: any key in it can create reports naming
   arbitrary people, and clear the contact details of anyone hex.pm named. Unset means the endpoint accepts nothing, which is the
   safe failure. Rotation is manual on both sides: hex.pm publishes no
   key-discovery endpoint today, so a key change there is a coordinated
   config change here. hex.pm must also be pointed at the same URL this
   deployment serves, since the token's audience is checked against it.
11. **Keep `HEX_SIGNING_KEY` to this deployment, and pin only its public
   half at hex.pm.** hex.pm answers any request signed with that key with
   the primary email address of the named account, hidden or not, so whoever
   holds the key can ask for any hex.pm user's address. Unset means the
   lookup fails closed. Rotation is manual on both sides, as for item 10:
   `mix generate_hex_service_key` makes a pair, and the public half goes
   into hex.pm's pinned set under a new `kid` before the old one leaves it.
12. **API consumers: escape the markdown and HTML fields before rendering
   them.** The JSON API serves stored author content as written; Varsel
   sanitizes at its own render sinks, not at rest (§9).

---

## 11. Known misuse patterns

- **Treating any configured MITRE endpoint as a sandbox.** The publish
  pipeline has no dry-run. *What it looks like:* pointing
  `MITRE_CVE_API_BASE_URL` at staging and running a publish to "test" the
  flow. *Why unsafe:* every publish leaves the machine and mutates a real
  record at whichever endpoint is configured. *Instead:* exercise the flow
  against a mocked MITRE client; lifecycle up to `approved` never calls MITRE.
- **Pointing `repo_url` at an internal host.** A case editor trying to aim
  server-side egress at an internal service. *Why unsafe:* would reach hosts
  behind the app's network boundary. *Blocked by:* the https-only constraint
  plus the public-address check, which rejects any `repo_url` whose host
  resolves to a private/internal range — on top of the POC/assignee privilege
  bound.
- **Assuming `cna_override` output is validated.** It is a raw merge patch;
  its author can produce a malformed/non-standard container. *Instead:* rely on the
  `ValidCveRecord`/cvelint/schema validation that still runs on
  `request_publish`.
- **Treating a supporter as low-trust.** A supporter assigned to a case can
  read embargoed advisory content, add people to the case and drive git
  egress; assignment is a meaningful grant, not a read-only role.

### 11a. Known non-findings (recurring false positives)

Sobelow/credo suppressions are each documented at the suppression site —
inline `sobelow_skip` with a reason, plus `.sobelow-skips`/`.sobelow-conf` — so
a triager who hits one of those flags sees the justification there.

| ID | Reported as | Why it is not a finding |
| --- | --- | --- |
| `KNF-ROUTER` | "Route X has no authentication check." | No route does. The router resolves an actor and stops; the policy on the first action the page runs is the check. Grepping the router for a role gate finds nothing by design (§4). |
| `KNF-EMPTY` | "Reading resource X as an anonymous caller returns success." | For a filter-scoped resource it returns `{:ok, []}` — success with no rows, which is how an Ash filter policy denies (§4). A finding only if rows actually come back, and none do. |
| `KNF-AUTHORIZE-FALSE` | "`authorize?: false` appears in the code." | Only under `test/` and `dev/`, which a `prod` build does not compile. App code carries none: the flag is banned by a credo check, and internal operations run as policy-named identities (`P-AUTHZ`). |
| `KNF-CVELINT` | "The `cvelint` call passes user input to an external program." | The binary is executed directly — no shell — with a fixed argument list, and the record reaches it on stdin rather than as an argument (`P-NO-SHELL`). |
| `KNF-SSRF` | "`Exgit.clone(repo_url)` is an SSRF sink." | Constrained to https and a public-resolving host, pinned at connect (`P-EGRESS`). The residual reach to *public* hosts is deliberate (§9) and needs POC/assignee privilege (§4). |
| `KNF-RESOLVE` | "A supporter can resolve proposals like a POC." | Accepting or declining a proposal on an assigned case is intended supporter authority; assignment is the grant (§11). |
| `KNF-AVATAR` | "An avatar URL exposes the MD5 of a user's email." | Known and accepted (§9): the hash confirms a guessed address to someone who can already read that user's row. Reported often because the hash is recognisable. |
| `KNF-STALE` | "A concurrent edit fails with a stale-record error." | The optimistic lock doing its job (§4): the row moved between read and write, the write rolled back whole, and a reload-and-retry succeeds. Not a data race — it is what prevents one. |
| `KNF-MANUAL-TOKEN` | "The manual-request token lets its holder act as the POC." | It authorizes the two steps of one request: read that request's body, and post one answer that is recorded only if it names the request's repository and advisory. The recording runs actions that still demand the POC role and revokes the token. It is an AshAuthentication token of purpose `github_manual`, which the library refuses as a bearer credential, so it cannot stand in for a session and reaches no other action (§4). |
| `KNF-HIGHLIGHT` | "`code_block/1` passes highlighter output to `raw/1` without the sanitizer." | The highlighter escapes its input, so a payload renders as inert text (§6a, `P-RENDER`). |
| `KNF-API-MARKDOWN` | "Markdown from the JSON API is not escaped." | Sanitization runs at each render sink, not at rest (§9). Escaping is the consumer's obligation (§10). |

**An entry here describes an outcome, not a promise to disregard the
evidence.** Each says what the code does and why the flag is expected. A
report that *demonstrates* the stated control does not hold — a caller string
that reaches a shell, an anonymous read that returns rows — is `VALID`, not
`KNOWN-NON-FINDING`. Match on the behaviour, not on the shape of the report.

---

## 12. Conditions that would change this model

- Adding a **plugin/extension/webhook** surface, or any dynamic code/tool
  loading (today the MCP/GraphQL tool list is fixed).
- Making Varsel **multi-tenant** or self-hostable by third-party CNAs.
- Accepting a **new attacker-controllable input** that reaches a subprocess,
  a network egress, or an unsafe render sink — especially any new consumer of
  `report_json` beyond the triage UI, or any new `unsafe: true` render path.
- **Taking on volume-based DoS as a goal** — adding in-app rate limiting to a
  surface beyond report submission, or otherwise defending request volume in
  the application rather than at the edge. That moves the surface out of §3
  and into a §8 property, and the model updates in the same change.
- **Adding a GraphQL subscription.** None is declared today, so `/ws/gql`
  carries no live data path; adding one puts pushed data on a transport whose
  authentication is written by hand rather than inherited from the router
  (§4).
- **Adding a third login provider**, or changing what a provider's `sub` means
  — account identity rests on that value being stable and non-reusable (§7).
- **Giving `CveValidation` a policy**, or adding another resource with no
  policy authorizer. The login gate on `/gql` and `/mcp` is currently the only
  thing scoping those actions (§4).
- **Exposing a paper-trail version resource** on any surface. The absence of
  a surface is all that keeps those rows private (§4).
- Opening any **currently-public read** to more data, or any
  **currently-POC-only** action to supporters.
- Adding another **build-gated authentication or authorization bypass**
  (as the mock login is, §5a), or making an existing one reachable in a
  `prod` build — whether by runtime flag or by compiling `dev/` into it.
- Removing a resource's strict `actor_present()` policy, or adding a private
  resource without one. The check is what turns an anonymous request into a
  refusal instead of an empty result (§4), and it is the only reason a
  console page can ask `Ash.can?` whether to render at all. Dropping it does
  not open a hole — the filter policies still scope the rows — but it does
  silently change a 401 into a blank page, and the model's claim that the two
  layers agree stops holding.
- **Widening a policy's condition past reads** — a `policy always()`, or an
  `action_type` list that picks up writes. A broad policy that grants decides
  every action no other policy names, which is what turns "an action nobody
  wrote a policy for" from refused into permitted (§4).
- Adding a state-machine resource or update action **outside the
  optimistic-lock pattern**, exempting one from it beyond the ones §4
  names, or **widening the import's upsert condition** —
  each reopens the stale-write and import-overwrite classes `P-EDIT-STATE` and `P-IMPORT`
  close.
- **Adding an update to `Case`, `CveRecord` or `Proposal` that no policy
  names.** The state-machine policy grants it to everyone (§4).
- Re-introducing a **route-level role gate** in the router. The model rests
  on there being exactly one place that decides (§4); a second one that can
  drift from the policies is the condition this section exists to catch.
- **Widening what a manual-request token reaches** — a longer life, a second
  use, or a step beyond the request's own body and answer. The token is the
  whole of the authorization on `/api/github/manual` (§4).
- **A new builder of a service actor outside the subsystem it names.** That
  each `Varsel.Service` actor comes only from its own subsystem is what the
  policies naming its system authorize (§4). Another builder makes the actor
  say less than the policy reading it assumes.
- **Exposing BEAM distribution beyond the private 6PN segment**, or clustering
  across a boundary the org does not control — the §3 exclusion assumes that
  port is unreachable, and nothing but the network keeps it so.
- A report that **cannot be routed** to a §13 disposition — a `MODEL-GAP`;
  add the property to §8/§9 rather than making an ad-hoc call.

---

## 13. Triage dispositions

| Disposition | Meaning | Licensed by |
| --- | --- | --- |
| `VALID` | Violates a §8 property via an in-scope §7 adversary and §6 input. | §8, §6, §7 |
| `VALID-HARDENING` | No §8 property broken, but a §11 misuse is easy enough to warrant hardening (e.g. a `repo_url` public-host allowlist on top of the https + public-address checks). Fixed at maintainer discretion. | §11 |
| `OUT-OF-MODEL: trusted-input` | Requires control of an input the model marks trusted at that privilege (e.g. `repo_url`/`cna_override` from below POC/assignee; `cve_json` on the publish path from below POC; catalog-sync URLs). | §6 |
| `OUT-OF-MODEL: adversary-not-in-scope` | Requires POC privilege, DB/host or private-network access, a TLS break, a hex.pm intake key, or control of MITRE/GitHub/Hex.pm/SMTP. | §7 |
| `OUT-OF-MODEL: unsupported-component` | Lands in the `/dev/*` tooling, or in the mock login (`/auth/user/mock/*`). | §3 |
| `OUT-OF-MODEL: non-default-build` | Only manifests in a release built from a non-`prod` `MIX_ENV` (which ships `dev/`), or with `TEST_DEPLOYMENT` misconfigured. | §5a |
| `OUT-OF-MODEL: dependency-contract` | The root cause is inside a dependency that Varsel used as documented. Reported upstream; Varsel ships the fix by updating the dependency. | §6b |
| `BY-DESIGN: property-disclaimed` | Concerns a §9 disclaimed property or a §3 non-goal (volume-based DoS, `repo_url` egress to any public host within privilege, non-transactional outbound effects, at-rest sanitization, unbounded row/outbound-traffic counts). Per-operation bounds (`P-BOUNDS`) still apply; a report that one is missing or ineffective is not this. | §9, §3 |
| `KNOWN-NON-FINDING` | Matches a §11a recurring false positive. | §11a |
| `MODEL-GAP` | Routes to none of the above; triggers a §12 revision. | §12 |

**Precedence. The first rule that matches wins:**

1. An exact §11a match → `KNOWN-NON-FINDING`.
2. Behaviour of the `/dev/*` tooling or the mock login →
   `unsupported-component`.
3. An unsupported build or configuration → `non-default-build`.
4. Conformant use of a dependency that broke its own contract →
   `dependency-contract`.
5. Control of an input at too low a privilege → `trusted-input`.
6. An excluded capability → `adversary-not-in-scope`.
7. A disclaimed property or a non-goal → `BY-DESIGN: property-disclaimed`.
8. A violated §8 property → `VALID`. Otherwise an easy §11 misuse may be
   `VALID-HARDENING`.
9. No conclusion → `MODEL-GAP`.

**Three notes on the order:**

- **Dev-only code routes two ways.** If the report turns on that code being
  **present in a production build**, it is `non-default-build`, whatever the
  code then does. If it turns on how that code behaves where it does belong,
  it is `unsupported-component`.
- **A `repo_url` report turns on how the host resolves**, never on how the
  name looks. Resolves privately → `KNOWN-NON-FINDING`, the check already
  rejects it, at save time and again when the clone connects. Resolves
  publicly → `BY-DESIGN`, any public host is allowed on purpose. A report
  that gets a clone to actually reach a private address — by rebinding or
  otherwise — is `VALID` against `P-EGRESS`.
- **A wrong-actor report turns on which policies match the action** (§4), not
  on the framework's default. Read them; a matching policy that grants what
  the §2 caller roles do not is `VALID`.

**Escalate rather than close when a claim rests on somebody else.** One claim
here holds only while something outside this codebase does: that a login
provider keeps a subject stable and non-reusable (§7). A report arguing that
no longer holds is **escalated to the maintainers, not closed against the
reporter** — record the disposition for tracking, but answer the reporter as
an open question. Everything else in §13 closes on its own authority.
