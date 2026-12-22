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
third parties to run against their own CNA. Shared or self-hosted operation
is not a supported deployment shape today. (`README.md`)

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
  comments. As an observer, or through a list, that is all they get: no
  direct write, no resolution of a proposal, and no lifecycle action other
  than the withdrawal above. The write rule has
  two exceptions, both on the case's linked GitHub advisory and both written
  to the stored copy. An assigned user may read the advisory again
  (`GitHubAdvisoryLink.refresh`). An assigned user whose GitHub login
  reaches the App's installation on the advisory's repository may also write
  the case's fields onto it. The write carries their own token, so GitHub
  decides whether they may (`GitHubAdvisoryLink.push`, §5).

  Assigned as the case's *maintainer* or *coordinator* (`CaseRole`), they
  also work that case: they edit its content and facts, resolve its
  proposals, report it to GitHub and link, pull and push its advisory, add
  people and set their case roles, request review, and reopen it. Two
  limits hold. They never set a `repo_url`, and never accept a proposal that
  sets one (§4). They take no triage decision, do not close, and take no CVE
  ID.
- **Supporter.** A CNA collaborator. A supporter opens cases. On a case they
  are assigned to, a supporter:
  - edits content,
  - resolves proposals,
  - requests review,
  - reopens the case,
  - takes the next free CVE ID,
  - closes the case, which returns a drafted CVE ID to the pool,
  - splits the case,
  - adds people to it (`Case.grant_access`, invites).

  On an assigned case that is not accepted yet, a supporter takes the triage
  decisions: accept, reject, and merge into another case they are assigned
  to. A supporter cannot approve or publish, cannot name which CVE ID they
  take, cannot reject one at MITRE, and cannot assign themselves to a case. A case they see only through
  a pre-disclosure list gives them the access of a role-less user.
- **POC (point of contact).** The privileged CNA operator. A POC has full
  lifecycle authority, which includes publishing to MITRE, assigning roles
  and granting case access.

Below POC, the role says what kind of act someone may perform, and the
assignment says which case. A POC assigns anyone to any case. An assigned
supporter, maintainer or coordinator adds people to that case only, in any
case role. A case role widens what a user without a CNA role does on that one
case, never beyond a supporter's rights there.

A pre-disclosure list also says which case, for reading, commenting and
proposing only. Only a POC creates a list, subscribes users to it, puts a
case on it, and sees any of these. A subscriber sees the cases, not the list.

A *selector* list takes every open case whose affected packages match its
patterns. So whoever writes a case's affected packages also decides which
selector lists see the case.

**How someone becomes a user.** Sign-in is OAuth-only, with GitHub or Hex.pm.
`Varsel.Accounts.User` has no password strategy, no magic link and no
confirmation strategy. The router still declares `reset_route`,
`confirm_route` and `magic_sign_in_route`, so those paths render. With no
strategy behind them, they cannot authenticate anyone.

Registration is open: anyone with an account at a configured provider becomes
an authenticated user. Registering grants no role. Only a POC ever sets a
role, so the first one is set out of band. An operator with a shell on the
release runs `bin/promote-to-poc <user-id>` against an account that has
already signed in (`release.ex`).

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

- **Multi-tenant / third-party self-hosting.** Varsel has no tenant model and
  does not isolate independent CNAs on one instance. A report that assumes
  tenant-to-tenant isolation is out of model.
- **Attackers who already hold a POC account.** A POC is a fully trusted CNA
  operator with authority to publish to MITRE, assign roles, and reach every
  outbound integration. A threat that requires being a POC, or convincing one
  to act, is a governance or insider concern (§7).
- **Attackers with access to the private cluster network.** The nodes cluster
  over BEAM distribution on Fly's private 6PN segment, which is trusted (§5).
  `RELEASE_COOKIE` keeps a node out of a cluster it was not meant to join. It
  does not stop an attacker who is already on that network
  (<https://www.erlang.org/doc/system/distributed.html>). A report that
  assumes reach to the distribution port, or sight of inter-node traffic, is
  out of model.
- **The developer tooling under `/dev/*`.** A production build does not
  compile it (§5a). What those tools do is out of model.
- **The mock login** (`/auth/user/mock/callback?role=…`). It signs the caller
  in as a dummy user of any requested role, POC included, with no credential.
  Where it exists, it voids every §8 authorization property. A production
  build does not declare it (§5a). A finding against its behaviour is
  `OUT-OF-MODEL: unsupported-component`. A finding that a production build
  declares it is a build or deployment error (§10), not a code defect.
  (`router.ex`, `user.ex`)
- **The `cvelint` and `exgit` third-party tools themselves.** Varsel invokes
  them. Bugs inside them are upstream (§6b).
- **Correctness of the CVE/OSV data content.** Whether a published advisory
  is factually accurate or complete is an editorial matter of the CNA
  process, not a security property of this software.
- **Availability, and denial of service by request volume.** Varsel makes no
  uptime, latency or throughput guarantee, and resisting volume-based DoS is
  not a goal of this application. A report that an endpoint can be called
  often enough to degrade the service is out of model, whatever the endpoint.
  Varsel bounds only what a single operation can consume (`P-BOUNDS`). The
  in-app exceptions are caps on report submission and on comments below a
  CNA role, abuse mitigations (`P-INTAKE`). `D-VOLUME` lists what has no
  limit.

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
  github -- advisory poll --> jobs
  jobs -- mail --> smtp
  jobs -- git fetch --> repohost
```

The primary trust boundary is authentication plus role.
`Ash.Policy.Authorizer` guards every Ash resource, with two exceptions named
below: `CveValidation`, which holds no data, and the audit trail's version
resources, which no surface exposes. The web pipelines (`router.ex`) resolve
a user from one of three credential types: API key, session JWT or OAuth 2.1
bearer. Every action re-applies its policy. Two more tokens name a system or
a single request, and are described below. No zone inside the app is trusted
as a whole. LiveView mounts also re-run authorization on refetch.

**Some actors are systems.** `Varsel.Service` defines one actor per internal
system (`service.ex` lists them). Each is built only by the subsystem it
names, carries no role, and may do exactly what the policies naming its
system grant. `identity_claim` has several builders: the case changes that
resolve a provider handle to an account. `case_roles` reads one field, a
user's global role, to make a POC or supporter on a case its coordinator.

One of the actors sits on a request boundary. `/api/hex/reports` takes
reports from hex.pm. `/api/hex/erasures` takes hex.pm's notice that it erased
an account it had named to us. An ES256 or ES384 service token proves which
system is calling, and the request then runs as that system:

- The token's audience is the configured URL of the route it is posted to, so
  a token for one route is refused at the other.
- An absent or unparseable key set admits nobody.

(`router.ex`, `hex_service_auth.ex`, `service_token.ex`, `service.ex`)

**One route group authorizes on a token bound to one row.**
`/api/github/manual/:id/request` and `/result` take no login. A POC prepares
a `GitHubManualRequest` on the GitHub tab or on the cases console. Only a POC
who may run the action the request stands in for, on that case or link,
prepares one. An open names neither, since the case does not exist until the
answer arrives. The POC role alone authorizes it.

The POC gets a one-time token, shown once in a command. The token:

- is an AshAuthentication token of that POC with the purpose `github_manual`,
- has a 15-minute life,
- carries the request's id as a claim.

The library marks any purpose other than `user` unusable as a bearer
credential, so the token cannot stand in for a session. The token decides the
step. Recording the answer revokes the token in the same transaction. The
recording runs as the POC who prepared the request, through link and case
actions that also demand the POC role. (`github_manual_request.ex`,
`may_run_action.ex`, `mint_token.ex`, `token_matches.ex`, `record_answer.ex`,
`github_advisory_link.ex`)

**The boundary is enforced in one place.** The router runs a single
`:live_user` hook that resolves the actor and does nothing else. It does not
gate routes by role, and there is no route-level allowlist to keep in step
with the policies. A caller who requests a page they may not have reaches the
LiveView. The first action it runs refuses, and that refusal produces the
error page. (`router.ex`, `live_user_auth.ex`)

**Refusal is not the only way a policy says no.** Ash policies fail in two
ways. A *strict* check (`actor_present()`, `actor_attribute_equals`) is
decided before any query runs and produces a `Forbidden` error. A *filter*
check (`relates_to_actor_via`, `expr(id == ^actor(:id))`) authorizes the
action and narrows the rows, so an unauthorized caller gets an empty result,
not an error. Both are correct outcomes. The top-level private resources
carry a strict policy on reads, so an anonymous read is refused.

**Those strict policies match reads only.** A policy that matches an action
and grants is the whole decision for it. A policy that matched every action
would decide every action no other policy names. The strict grants are scoped
to `action_type(:read)`, so each write must be named by a policy of its own,
and an action no policy names is refused. A new action on any resource is
forbidden until someone writes a policy for it.

**Updates on the three state-machine resources are the exception.** `Case`,
`CveRecord` and `Proposal` each open with a policy that matches every update
and grants on a valid transition (`AshStateMachine.Checks.ValidNextState`). A
new update on one of them is therefore permitted to everyone until a policy
names it. Each update that only a job may run is named in a policy that
forbids it, so only the AshOban bypass reaches it.

**A role-less caller is filtered, not refused.** `Case`'s strict policy asks
only that someone is signed in. The filter policy after it decides which
cases they may see. A role-less caller gets the cases they are assigned to,
or that a pre-disclosure list they subscribe to holds. When there are none,
the result is an empty list. `GitHubAdvisoryLink` and `CommentReaction` carry
the same strict gate. Every other private resource (case children, proposals,
comments) is filter-scoped the same way. An empty list is therefore not
evidence of a missing policy. A report premised on a private resource
returning `{:ok, []}` rather than an error is a known non-finding
(`KNF-EMPTY`). (all `policies do` blocks)

**A write can also fail because the row moved.** The three state-machine
resources (`Case`, `CveRecord`, `Proposal`) carry an optimistic lock on their
updates. A write binds to the version of the row the caller loaded. If the
row has changed since, the write fails with a stale-record error and the
whole transaction rolls back, including anything a hook already did inside
it. State-machine transitions are also validated against the stored row, not
the caller's copy. Both are correct outcomes of concurrent editing: the
caller reloads and retries against current state (`KNF-STALE`). Six `Case`
updates are outside the lock: `Case.refresh_derivation`, `Case.grant_access`,
`Case.report_to_github`, `Case.set_predisclosure_lists`,
`Case.sync_predisclosure_lists` and `Case.remind_disclosure_overdue`.
(`case.ex`, `cve_record.ex`, `proposal.ex`)

**Every change is also written to an audit trail.** A versioned resource
writes a version row for each change, with the changed fields and the acting
account. The rows hold case content, comment bodies and report payloads. They
leave out email addresses, tokens and sign-in details. A version resource has
no policy authorizer, and no page, GraphQL type or MCP tool exposes one. A
daily job deletes each version one month after it was written.
(`Varsel.AuditTrail`, the `paper_trail` blocks)

**The websocket carries the same login requirement as `/gql`.** `/ws/gql`
authenticates the connection itself in `connect/3`, from an API key or an
OAuth token in the connect params. Policies apply to socket-borne documents
as they do to posted ones. (`graphql_socket.ex`, `endpoint.ex`)

**A socket's authority ends when its credential does.** A socket resolves its
actor once at connect and keeps it, so withdrawal is pushed to the
connection:

- Deleting an API key closes the sockets it opened.
- A role change or account deletion closes that user's sockets.
- A credential that carries an expiry (an OAuth token, or an API key with
  `expires_at`) closes its socket at that moment.

(`socket_disconnect.ex`, `disconnect_sockets.ex`, `graphql_socket.ex`)

**Data flow across the boundary:**

1. **Public read.** Anonymous request → read action → policy filters to
   `state == :published` (CVE), to the messages whose window holds now
   (system messages), or `always()` (OSV/CWE/CAPEC) → serialized JSON/HTML.
   No write path. (`cve_record.ex`, `system_message.ex`, `osv_record.ex`)
2. **Report intake.** Authenticated user → `Case.submit_report`
   (`actor_present()`) → arbitrary `report_json` and any attached files
   persisted, and a case in
   `:submitted` opened with the submitter assigned → a `report_submitted`
   notification to every POC, in-app and as an email per their preferences
   (`P-MAIL`). (`case.ex`, `take_report.ex`, `notifications/`) A maintainer
   submits a GitHub advisory the same way through
   `Case.submit_from_github_advisory`. The advisory is read from GitHub as
   them (§6). The case opens with its title and linked to it, with no report.
3. **hex.pm report intake.** hex.pm (service token, no user) →
   `Case.submit_report_from_hex` → report, and a case in `:submitted` that
   the people hex.pm named can access (§6). The case invites carry
   third-party email addresses for people who never signed up here. They are
   the app's only store of personal data about non-users. (`P-CONTACT`;
   `hex_report_controller.ex`, `take_report.ex`, `admit_named_people.ex`)
4. **hex.pm erasure notice.** hex.pm (service token, no user) →
   `erase_hex_contact` → clears addresses on hex.pm case invites (§6).
   (`hex_erasure_controller.ex`, `case_invite.ex`)
5. **Manual GitHub request.** POC prepares a request → the POC's terminal
   sends it to GitHub and posts GitHub's answer back → the answer is stored
   on the case's `GitHubAdvisoryLink`. Varsel itself makes no GitHub request
   for it. (`github_manual_controller.ex`, `record_answer.ex`)
6. **Editorial.** POC/assigned-supporter → case + child rows (facts) →
   render-time derivation clones `repo_url` → rendered CNA container.
   (`derivation.ex`, `git_repo.ex`)
7. **Publish.** POC → `request_publish` → Oban worker → MITRE CVE Services
   API (outbound, authenticated with CNA API key).
   (`cve_record.ex`, `mitre_cve_api.ex`)

### Reachability preconditions (the triager's first test)

For a finding to be in model, it must be reachable at the privilege it
claims:

- **Anonymous read surface** (HTML/JSON/feeds, the CWE browser, and the
  unauthenticated LiveViews of §2). Reachable from anonymous HTTP. A finding
  is in model only if it lets an anonymous caller read a non-`published`
  record, a system message outside its window, or any other resource whose
  policy is not `always()`-public. GraphQL and MCP expose the same reads but
  require a login, so a "public data over GraphQL/MCP" claim is an
  authenticated-read claim.
- **`repo_url` git egress.** Reachable only by a POC or a supporter assigned
  to that case. Everyone else on the case, a maintainer or coordinator
  included, can only propose a `repo_url`, so the host is reached when a
  supporter or POC accepts the proposal. A maintainer or coordinator may add
  an OTP, Elixir or Gleam package, whose preset fixes the URL. A finding
  that assumes an ordinary authenticated user, anyone on a case without a
  CNA role, or an anonymous caller controls `repo_url` is out of model. `P-EGRESS` and `D-PUBLIC-HOST` state which
  hosts the egress reaches. (`affected_package.ex`)
- **CIMD `client_id` egress** (`/oauth/authorize`). Reachable by anyone. It
  is the lowest privilege from which Varsel can be made to open an outbound
  connection. The caller picks the URL, and the fetcher decides whether it is
  reached (§6). A finding here is in model at anonymous privilege, and one
  that reaches a non-public address is in model outright. Volume is §3.
  (`oauth2_server.ex`)
- **Report intake.** Reachable by any authenticated user. `report_json` is
  fully attacker-controlled at that privilege. The question is the downstream
  sink, the triage UI.
- **hex.pm report intake and erasure notice** (`POST /api/hex/reports`,
  `POST /api/hex/erasures`). Reachable by anyone holding a signing key from
  the configured key set, and by no one else. The service-actor paragraph
  above states the token check. A finding premised on an unauthenticated
  caller reaching it is out of model unless the token check itself is
  defeated. Reaching the action from another surface gains nothing on its
  own, since the actor is what it authorizes on.
- **Manual GitHub request steps** (`GET /api/github/manual/:id/request`,
  `POST /api/github/manual/:id/result`). Reachable by anyone holding the
  request's one-time token, for 15 minutes and until its answer is recorded.
  The token paragraph above states who prepares a request. The holder can
  read that request's body, which is case content a push or report would
  send, and post one answer. A finding premised on reaching either step
  without the token is out of model unless the token check itself is
  defeated.
- **CVE validation** (`validate_cve_record`, `…_schema`, `…_cvelint`,
  `…_hex_packages`, `…_eef`). Reachable by any authenticated user, over
  GraphQL and MCP. These actions read nothing and write nothing.
  `Varsel.CVE.CveValidation` carries no authorizer. The login gate on those
  two surfaces is the access control. It is the lowest privilege from which
  the cvelint subprocess and hex.pm egress can be driven, with fully
  caller-supplied JSON. A finding in those sinks is in model at
  authenticated-user privilege, not POC.
- **Catalog sync / MITRE import.** The egress targets are compile-time
  constants (the CWE/CAPEC/OTP-versions URLs) or an operator-configured
  endpoint (`MITRE_CVE_API_BASE_URL`, and `HEX_BASE_URL` for hex.pm). No
  actor picks where these requests go. A finding premised on an actor
  controlling those URLs is out of model.
- **CVE lifecycle writes.** POC-only. The one step reachable below POC is
  the assignment of the next free CVE ID, which a supporter triggers on an
  assigned case through `Case.assign_cve_id` (§2).
- **A visible button is not a reachable action.** The console decides what to
  draw by asking the same policies that authorize the request. A finding that
  an affordance is shown to the wrong actor is in model only if the
  underlying action also runs for them. If the click is refused, the
  affordance is a cosmetic defect, not an authorization one.
  (`case_detail_live.ex`, `cve_list_live.ex`)

---

## 5. Assumptions about the environment

- **Runtime:** Elixir/OTP on the BEAM, PostgreSQL as the only datastore, the
  Bandit HTTP server, and Oban for background jobs. The runtime is
  memory-safe, so the memory-corruption class is not applicable here.
  (`mix.exs`, `config.exs`)
- **Deployment:** behind TLS (Fly.io). The environment supplies `PHX_HOST`
  and all secrets. In prod the app forces HTTPS and sends HSTS (`force_ssl`).
  The Fly.io edge terminates TLS, so the app reads the original scheme from
  `x-forwarded-proto`. (`prod.exs`)
- **Clustering:** prod runs more than one machine, clustered over BEAM
  distribution on Fly's private IPv6 network (6PN). The app assumes that
  segment is org-private. Distribution is not exposed publicly, and §3 puts
  reaching it out of scope. Three controls travel over cluster PubSub: the
  socket disconnects when authority is withdrawn (§4), the report rate limit
  (`P-INTAKE`) and the replay check on hex.pm service tokens. A node outside
  the cluster does not see them. (`env.sh.eex`, `release.yml`, `fly.toml`)
- **Secrets at rest:** DB access control protects the `report`/case data.
  OAuth clients are public clients and have no secret. The access and
  refresh tokens that a provider sign-in stores on its identity are
  encrypted with the Cloak/AES-GCM vault
  (`CLOAK_KEY`, `runtime.exs`, `user_identity.ex`). `HEX_SIGNING_KEY` is the
  private key that signs Varsel's own requests to hex.pm. Only the
  environment holds it (`service_token.ex`). The GitHub credentials follow
  below.

**GitHub credentials.** A GitHub API request carries one of three credentials
(`credentials.ex`):

- **The App's JWT**, signed with `GITHUB_APP_PRIVATE_KEY`, which the
  environment holds. It lists the App's installations and mints installation
  tokens (`app.ex`).
- **An installation token**, stored on its installation's row and encrypted
  with the Cloak vault. It is minted without narrowing, so it covers every
  repository of its installation with all the App's permissions. A POC, the
  public-read path and the advisory poll may get one. The home
  organization's token serves the global advisory database, handle lookups
  and the OTP versions table. An installation's token lists its
  repositories (`installation.ex`, `sync_from_github.ex`).
- **A person's App user token**, stored at their GitHub sign-in and encrypted
  with the same vault. It reaches only what both the person and the App can
  reach. It expires after eight hours, and the refresh token stored with it
  renews it before use. It is used only as that person: for advisory reads
  and writes, for listing an organization's owners and team members, and for
  listing the App's installations that the person reaches and the
  repositories of each that the person can access (`user_token.ex`,
  `refresh_access_token.ex`, `advisories.ex`, `organizations.ex`,
  `sync_github_installations.ex`).

**The caller-first rule.** A request on a repository uses the caller's own
token, and only when the caller's login reaches the App's installation on
that repository. GitHub then attributes the request to the caller and decides
whether they may make it. For a POC only, the request goes with that
installation's token in four cases: the POC has no GitHub identity, their
login does not reach the installation, their own token does not renew, or
GitHub answers their request with 404 or 403. GitHub attributes such a write
to the App.

**What the app does to its host (side-effect inventory):**

- **Opens outbound network connections:** yes.
  - To MITRE (`cveawg`, `cwe.mitre.org`, `capec.mitre.org`).
  - To GitHub and hex.pm as OAuth IdPs and for handle lookups.
  - To the GitHub API, for the uses of the credentials above (`client.ex`,
    `app.ex`).
  - To `repo.hex.pm` for the package registry.
  - To the SMTP relay.
  - To the public https URL that an anonymous caller hands `/oauth/authorize`
    as a CIMD `client_id` (§6).
  - To the public https host that a case's `repo_url` names, during
    derivation (§6).

  Each GitHub request carries one of the credentials above, or none where
  the App is not configured.
- **Spawns a subprocess:** yes, the `cvelint` binary (`P-NO-SHELL`).
  (`cvelint.ex`)
- **Sends email:** yes, through SMTP. A notification goes to a user's
  `notification_email`, gated by that user's own per-kind and delivery-mode
  preferences. One invite email goes out per case invite to a person with no
  account. Its address is the one GitHub or hex.pm reports for the handle or,
  when the provider lists none, the one the inviter supplies. (`emails.ex`,
  `resolve_contact.ex`)
- **Writes to disk:** only uploads in transit. A file uploaded with a comment
  or a report lands in a temp file until the action stores it in the
  database: a LiveView upload of a signed-in user, or a multipart part of a
  `/gql` request. `/gql` parses multipart only after it accepted a
  credential, and no other route parses it. `cvelint` reads from stdin, and
  `exgit` and the catalog unzip are in-memory. (`router.ex`,
  `live_attachments.ex`, `cvelint.ex`, `weakness.ex`, `git_repo.ex`)

**Derivation is one process per repository.** Every git clone, fetch and
graph walk runs inside a per-`repo_url` GenServer. One slow or hostile
`repo_url` occupies only its own server while other repositories derive
concurrently. `P-BOUNDS` caps a single server: its work time, its memory and
its walk. A server that passes its time or memory bound is killed and not
restarted. Memory grows with the number of distinct URLs derived within one
TTL window, and there is no count-based eviction. The POC/assignee privilege
needed to add a package bounds that in practice (§4). (`git_repo.ex`,
`git_repo/server.ex`, `application.ex`)

### 5a. Build-time and configuration variants

| Knob | Default | Effect on model |
| --- | --- | --- |
| `MIX_ENV` (compile) | `prod` for releases | A release built from any other env exposes an unauthenticated POC sign-in, and this model no longer holds. `MIX_ENV` is the only switch for the `/dev/*` tooling and the mock login (§3). A non-`prod` build compiles the `dev/` directory and declares the mock strategy. There is no runtime or configuration override. (`mix.exs`, `dev/`, `user.ex`) |
| `TEST_DEPLOYMENT` (runtime) | `true` | When true, the app serves a disallow-all `robots.txt`, `X-Robots-Tag: noindex` and a warning banner. Must be set to `false` on the real production instance. An indexing and labeling control, not a security control (`D-ROBOTS`). (`config.exs`, `runtime.exs`) |
| `MAINTENANCE_MODE` (runtime) | `false` | `online` serves every request as anonymous, also one with an API key on the public JSON. It refuses sign-in, GraphQL, MCP, OAuth and the hex.pm and manual-GitHub APIs with 503, and runs no background jobs. `offline` opens no database connection and answers every request with 503. Neither mode grants anything. Empty counts as `false`. Any value other than `false`, `online` or `offline` stops the boot. (`maintenance.ex`, `plugs/maintenance.ex`, `application.ex`, `runtime.exs`) |
| `PHX_HOST` (runtime) | none (required) | The public host name. The origin that sockets accept and the token audiences derive from it. Unset, the app does not boot. (`runtime.exs`) |
| `HEX_BASE_URL` (runtime) | `https://hex.pm` | The host that is the Hex.pm identity provider, and that receives handle lookups and the signed contact lookup. (`runtime.exs`) |
| `DNS_CLUSTER_QUERY`, `RELEASE_COOKIE` (runtime) | unset | Clustering. Unset, a node runs alone and the controls that travel over PubSub stop at that node (§5). (`runtime.exs`, `env.sh.eex`) |
| `MITRE_CVE_API_BASE_URL`, `_ORG`, `_USER`, `_KEY` | none (all four required) | Point the publish pipeline at a MITRE endpoint and hold its credential. Every configured endpoint is a real remote system, MITRE's shared staging included, so any publish leaves the machine (`D-STAGING`). (`mitre_cve_api.ex`) |

**Support posture.** Only `MIX_ENV=prod` is a supported production build.

---

## 6. Assumptions about inputs

**Default trust posture.** All Ash action parameters are treated as
attacker-controlled at the privilege of the actor allowed to call the action.
Ash validates types, and the policies gate who calls what. The table lists
the exceptions worth tabulating: the places where the *content* of an input
reaches a sensitive sink.

`Control kind` names what the actor controls. It changes the disposition:
control of a payload's bytes is a different finding from control of its size
alone.

| Surface | Parameter | Control kind | Attacker-controllable? | Sink / caller must |
| --- | --- | --- | --- | --- |
| `Case.submit_report` | `report_json`, `report_body`, `summary`, `advisory_url` | data + size | Yes: any authenticated user | Persisted, with a size cap and, for a role-less reporter, a rate cap (`P-INTAKE`). Shown in the triage UI through `code_block/1`, which escapes it (`KNF-HIGHLIGHT`). The notification emails carry no content (`P-MAIL`), so the payload never leaves the authenticated console. |
| `Case.submit_report_from_hex` (`/api/hex/reports`) | `summary`, `description`, `package` | data + size | Yes: whoever holds a configured signing key, on behalf of a hex.pm user who is not authenticated here | Persisted whole in `report_json`. Same triage UI and notification emails as a web report. |
| `Case.submit_report_from_hex` | `reporter` / `maintainers` (`username`, `email`) | data | Yes: same | Each handle becomes access to the report's case, the report payload included: the reporter as an observer, each maintainer as the case's maintainer, who edits it directly (§2). The reporter's handle is stored on the report. A later hex sign-in with it makes that account the reporter. hex.pm asserts that these people are real and their addresses verified. We store the assertion, not a verified fact (§7) |
| `erase_hex_contact` (`/api/hex/erasures`) | `username`, `email` | data | Yes: whoever holds a configured signing key | Clears `email` on every hex.pm invite matching either, which cancels an invite email not yet sent. Nothing else is written and nothing is returned. A key holder can blank any hex.pm-named person's address and learns nothing (§10 item 10) |
| `Comment.post`, `Case.submit_report` | `attachments`: each file's bytes, filename and declared content type | data + size | Yes: whoever may comment on the case, or any authenticated user for a report | Stored in the database, per file and per comment or report size-capped by the database itself, and for a role-less user rate-capped (`P-INTAKE`). Nothing inspects the bytes or checks the type against them (`D-ATTACHMENT`). Served back only to readers of the comment or report, as a download (`P-RENDER`), in base64 over GraphQL and the `get_attachment` MCP tool, or as an MCP resource. The filename reaches a `Content-Disposition` header and a ZIP entry name, both cleaned (`attachment_controller.ex`) |
| `Comment.post` | the mentions in `body` (`[@name](mention:<id>)`) | resource name | Yes: POC / assigned user, naming any account id | Name who gets a `:mentioned` notification. Only a POC or a user assigned to the case is notified, so a mention tells no one outside the case that it exists. The notification is content-free like every other (`fan_out.ex`, `mentions.ex`) |
| GitHub comment poll (`Comment.sync_from_github`) | the body, author login and URL of each comment on a linked advisory | data | Yes: whoever may comment on that advisory at GitHub, who need not have an account here | Stored as a case comment, length-bound (`P-BOUNDS`), and rendered through the comment sink of §6a. A new or changed comment raises a content-free notification to the case's people (`sync_from_github.ex`) |
| `Case.grant_access` / `CaseInvite.invite` | `email` | data | Yes: POC / assigned supporter only | One outbound invite email to that address. The address is accepted only when the handle's provider lists no address for the account, and refused when it lists a different one. One email per address per case (`resolve_contact.ex`) |
| `AffectedPackage` create/update | `repo_url` | resource name | Yes: POC / assigned supporter only. Constrained to `https://` and a publicly resolving host (`P-EGRESS`) | `Exgit.clone(repo_url)` → outbound https git egress to a public host (§4, `D-PUBLIC-HOST`) |
| `AffectedPackage` create/update | the repository *contents* at that `repo_url` | data + size | Yes: whoever runs that host, who need not hold a role here (§7) | Commit graph fetched and walked in memory, bounded per derivation (`P-BOUNDS`). Parsed by `exgit` (§6b). The repository's release tags decide the affected versions that the case renders into the published CVE and OSV record (`reachability.ex`) |
| `Case.report_to_github` | `owner`, `repo`, `description` | resource name + data | Yes: POC / assigned supporter only, on an unlinked case in `:draft` or `:review`, decided before the write (`case.ex`) | `owner` and `repo` become path segments of one `api.github.com` read and one write, encoded. The host is fixed. The write carries the description and the case's content to that repository's maintainers as a private vulnerability report, or opens a draft advisory there. Both follow the caller-first rule (§5) (`report_to_github.ex`, `credentials.ex`, `repositories.ex`, `advisories.ex`) |
| `Case.open_from_github_advisory` / `Case.submit_from_github_advisory` / `GitHubAdvisoryLink.link` | `advisory_url` | resource name | Yes: POC / supporter (open), any authenticated user (submit), or POC / assigned supporter (link) (`case.ex`, `github_advisory_link.ex`) | A submission takes only a repository advisory and writes only its title onto the case. A role-less caller has no credential but their own token, so a submission reads only what their own GitHub login sees on a repository the App's installation reaches them on (`advisory_url.ex`). The URL is parsed into the owner, repository and GHSA id of one `api.github.com` read, path-encoded. The host is fixed. A repository advisory is read under the caller-first rule (§5). Opening a case from it writes the advisory's prose into the case markdown, which renders through the sanitizing sinks of §6a like prose imported from a CVE record (`fetch.ex`, `advisories.ex`, `import.ex`) |
| `GitHubManualRequest.complete` (`/api/github/manual/:id/result`) | the posted JSON, GitHub's answer as the command relays it | data + size | Yes: whoever holds the request's one-time token (§4), on the POC's attestation that it is GitHub's answer. Nothing reads it again from GitHub | JSON only, bounded by the endpoint parser like every request body. Accepted only as an advisory whose `html_url` names the request's repository and, where the request names one, its GHSA id. It reaches the same diff and the same sanitizing sinks of §6a as an advisory Varsel read itself (`answer_names_request.ex`, `record_answer.ex`, `store_advisory.ex`, `pull.ex`) |
| `VersionEvent` | `commit_sha` | data | Yes: POC / assigned supporter | Regex-constrained to hex SHA before git use (`affected_package.ex`) |
| `CveRecord.request_publish` / `update` | `cve_json` (CNA container) | data | POC only | Validated (`ValidCveRecord`, cvelint, schema) then pushed to MITRE |
| `CveValidation.validate*` | `cve_json` | data + size | Yes: any authenticated user | The cvelint subprocess (`P-NO-SHELL`), and hex.pm lookups keyed on package names taken from the JSON. The record size, the subprocess run time and the number of lookups are each capped (`P-BOUNDS`). This resource has no policy authorizer. The login gate is the control (§4) |
| `Case.cna_override` | RFC 7396 merge patch on rendered container | data | POC / assigned supporter | Applied as the last render step. Can override any rendered field (`D-OVERRIDE`; `case.ex`) |
| GitHub OAuth | `user_info` (sub, preferred_username, name, email) | data | IdP-supplied, verified by GitHub | Stored as `github_id/handle/name/email` |
| Hex.pm OAuth | `user_info` (username as `sub`, email) | data | IdP-supplied by Hex.pm | Identity keyed on the username (§7). Email is opt-in-public there, so it is usually absent. It is never used to match an account (`P-IDENTITY`) |
| Account linking | `:strategy` path segment, and `linking_from_user_id` from the session | data | Any authenticated user | Names the account by id from the signed session, not from `current_user`. Linking an identity another account already owns is refused (`resolve_oauth_identity.ex`) |
| `/oauth/authorize` | URL-shaped `client_id` (Client ID Metadata Document) | resource name | Yes: anonymous | One outbound https GET per authorization request, then an upserted client row keyed on the URL. The fetcher rejects any host that resolves to a non-public address, pins the connection to the checked address and refuses redirects. It caps the body at 5 KiB and each phase at 5 s (`AshAuthentication.Oauth2Server.CIMD.ReqFetcher`, §6b) |
| `POST /oauth/register` (dynamic client registration) | `client_name`, `redirect_uris` | data | Yes: anonymous | A stored client row, length-bound and capped at 10 redirect URIs. The consent screen shows the name and the redirect URI, HTML-escaped (§6a). The redirect URI receives the authorization code, so it must be `https`, or `http` on a loopback host. An authorization request must name a registered one. A registered row does not expire (`ClientMetadata`, `oauth_client.ex`) |
| Sign-in pages (`/sign-in`, `/register`, `/reset`, `/auth/*`) | `return_to` query param | resource name | Yes: anonymous. Anyone can hand a victim a crafted sign-in link | Parked in the session, spent as a `redirect` target after sign-in. Constrained to a same-site absolute path (`P-RETURN`; `return_path.ex`) |
| MCP/GraphQL tool args | per tool | data | audience- and scope-gated bearer (mcp/gql) + role policy | Same Ash actions as above. No separate trust level |

**No caller supplies executable code.** No public action takes a callback,
template, or expression parameter, and there is no dynamic code loading (§2).

**Size / rate.** `P-INTAKE` caps the size of `report_json` and of attached
files, and the submission and comment rate of a role-less user. Users
holding a CNA role, and every other endpoint, are unbounded in-app
(`D-VOLUME`). Git derivation fetches an entire
commit graph (`tree:0`, no blobs) from `repo_url`. The filter is a request
that a host can ignore, so the server's time and memory bounds are what hold.
`P-BOUNDS` lists each bound with its current value. (`report_json_size.ex`,
`git_repo.ex`)

### Contract dimensions

One row per dimension a report might turn on. A finding about atomicity,
concurrency or exhaustion then routes to the claim that owns it, not to
`MODEL-GAP`. The runtime answers the dimensions in the first row.

| Dimension | Status | Boundary / conditions | Owned by |
| --- | --- | --- | --- |
| Memory safety, callback execution, untrusted deserialization | N/A | Memory-safe runtime. No caller-supplied code (§6). Nothing deserializes an untrusted object graph. Inputs are JSON and typed action arguments. | §5, §6 |
| Failure atomicity: database writes | claimed | An action commits or rolls back whole, hooks included. A write bound to a row the database has moved past is refused, not merged. | `P-EDIT-STATE` |
| Failure atomicity: outbound effects | disclaimed | Nothing rolls back a publish MITRE accepted, a mail the relay took, or a fetch that already connected. Retries may repeat them. | `D-OUTBOUND` |
| Concurrency: editorial writes | claimed | Concurrent edits to the three state-machine resources serialize through an optimistic lock. The loser is refused. | `P-EDIT-STATE` |
| Concurrency: derivation | claimed | One GenServer per `repo_url`, so a slow or hostile repository occupies only its own process. | §5 |
| Concurrency: credential withdrawal | claimed | A socket or LiveView holds the actor it resolved at connect/mount. Revoking the credential closes the connection. | §4, `P-SESSIONS` |
| Resource use: per operation | claimed | Each derivation, report and subprocess call carries a hard bound. | `P-BOUNDS` |
| Resource use: aggregate volume | out of scope | Resisting volume-based DoS is not a goal (§3). Nothing bounds how many operations an actor starts, how many rows they create, or how much outbound traffic they drive. The exceptions: report submission and comments below a CNA role. | §3, `D-VOLUME`, `D-ROWS`, `D-TRAFFIC` |
| Rate-limit accuracy | disclaimed | The in-app limits are abuse mitigations, not guarantees. Their counters reset on restart, and concurrent hits on different nodes can race past the cap. | `P-INTAKE` |

### 6a. Outputs and expected sinks

**Taint.** Most of what Varsel serves is its own structured data, built from
typed columns. Free-form prose is the exception. It is exactly as trustworthy
as whoever last wrote it.

For a record in our own CNA container, that writer is normally a POC or
assignee. MITRE holds write access to the container too, and the daily
`import_from_mitre` sweep upserts published records back over ours. Prose
read back from a published record, `supportingMedia` HTML especially, is
treated as content we did not necessarily author, and is sanitized on that
basis (`P-RENDER`). A finding that imported prose rendered unsanitized is
`VALID`. A finding that MITRE could alter a record is
`OUT-OF-MODEL: adversary-not-in-scope` (§7), since MITRE is a trusted
integration partner.

The record of an **upstream CVE** also carries the container of another CNA,
which neither Varsel nor MITRE wrote. A finding that its text renders
unescaped or unsanitized is `VALID`.

A comment that the poll reads from a linked GitHub advisory is in the same
class: its author is whoever may comment there.

| Output | Expected sink | Sink-safe? | If not, caller must |
| --- | --- | --- | --- |
| Case markdown → on-site HTML (`Markdown.to_display_html`, and `to_comment_html` for a comment) | Browser HTML | Yes. Rendered `unsafe: true`, then run through the `sanitize` (ammonia) allow-list (`P-RENDER`). An author's `style` does not survive. A `class` survives only where the app's own renderer emits it on that tag: the highlighter's classes, and the mention chip in a comment (`markdown.ex`) | n/a (sanitized) |
| Case markdown → `supportingMedia` text/html in published CVE (`Markdown.to_html`) | MITRE + downstream CVE consumers | Yes. Same sanitized Comrak output | n/a |
| CVE record prose → on-site HTML (`cve_view.ex` `prose/1`) | Browser HTML | Yes. `markdown/1` sanitizes its output. A `supportingMedia` HTML value, which may be MITRE-imported, is run through `MDExNative.Ammonia.safe_html/1` before render (`cve_view.ex`) | n/a (sanitized) |
| Code blocks: report payloads, proposal values and rendered CVE JSON (`code_block/1`) | Browser HTML | Yes. The highlighter (`lumis`) escapes its input. This output goes to `raw/1` without the ammonia pass (`core_components.ex`) | n/a |
| An upstream CNA's title and summary → the CVE page (`upstream_cve_notice/1`) | Browser HTML | Yes. HEEx text interpolation, so markup renders inert. No `raw/1` (`cve_view.ex`) | n/a |
| CVE record text, our container's and an upstream CNA's title and summary → the page's schema.org JSON-LD (`StructuredData`) | A `<script type="application/ld+json">` in the page head, read by search engines | Yes. JSON-encoded, then `Phoenix.HTML.json_escape/1` writes `<`, `>` and `&` as JSON escapes, so no value can end the element (`structured_data.ex`) | n/a |
| An attached file, or a ZIP of every file of a comment or report (`/attachments/...`) | The browser, as a download | Yes. `application/octet-stream` with `Content-Disposition: attachment`, `nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`, whatever type the uploader declared, so the file never renders in our origin (`P-RENDER`). The link is signed for one user and expires after five minutes. The read policy decides again on each request (`attachment_controller.ex`, `attachment_download.ex`) | n/a |
| An attached file, or every file of a comment or report, as an MCP resource (`eef-cna://...`) | An MCP host, which can act on an item's MIME type | Yes. An item keeps the uploader's declared type only for plain text, JSON, PDF and raster images. Every other file goes as `application/octet-stream`. The read runs as the caller, and a file they may not read is "not found" (`mcp_contents.ex`, `read_files.ex`) | n/a |
| CVE JSON / OSV JSON | Machine consumers, cross-origin | N/A (data). CORP is dropped for these (`D-CORP`; `public_resource.ex`) | n/a |
| Atom/RSS feeds | Feed readers, cross-origin | Yes. Built as an XML tree and encoded (`Saxy`), so every value is escaped (`P-XML`). Links are `~p` routes resolved against the endpoint, so they name the configured host, and the request's `Host` never reaches the document (`feed_controller.ex`) | n/a |
| Sitemap XML | Crawlers | Yes. Same as the feeds (`P-XML`). The host is the configured `Endpoint.url()`, not the request's (`sitemap_controller.ex`) | n/a |
| `avatar_url` on a user | Browser `img` | Public field. With a linked GitHub account it is that account's picture. Otherwise it is a Gravatar URL keyed on the MD5 of `notification_email` (`D-AVATAR`; `user.ex`) | n/a |
| Notification emails (immediate + digest) | Mail client: a text part and an HTML part | Yes. Fixed headers, and no case or report content (`P-MAIL`). The HTML part interpolates through `Phoenix.HTML.Engine`, so every value is escaped before MJML compiles it (`emails.ex`, `emails/*.mjml.eex`) | n/a |
| Case invite email | Mail client of a person with no account: a text part and an HTML part | Yes. Same shape and escaping. It carries the provider handle the invite names and a sign-in link, no case content and no inviter (`emails.ex`) | n/a |
| Published CNA container → MITRE API | MITRE (trusted) | JSON body. MITRE is a trusted sink | n/a |
| Case fields → the linked GitHub advisory (`GitHubAdvisoryLink.push`), or a new private report or draft advisory on a repository (`Case.report_to_github`) | GitHub, as the acting user or as the App | JSON body of typed fields and the advisory description rendered from the case's own sections as markdown. Written under the caller-first rule (§5) | n/a |
| A case comment → the comments on the linked GitHub advisory (`Comment.post` with `cross_post`) | GitHub, as the acting user or as the App | JSON body of the comment's own markdown, which its author asked to send: the cross-post is off unless they tick it. Its attached files stay here, and the body says so. Written under the caller-first rule (§5). A refusal from GitHub refuses the whole post, so the case holds no comment the advisory does not (`cross_post_to_github.ex`, `credentials.ex`, `advisories.ex`, `mentions.ex`) | n/a |
| The `gh` command of a manual GitHub request (`gh_command/3`), and its request body (`/api/github/manual/:id/request`) | A POC's shell, then GitHub as the POC's own GitHub account | Yes. The command interpolates only validated values: the configured endpoint URL, the request's UUID, a JWT of URL-safe Base64 segments, an API path and, to add a collaborator, a login (`build_request.ex`, `advisory_components.ex`). The body is the one the automatic push or report builds (`export.ex`, `report_to_github.ex`), or, to add a collaborator, GitHub's own collaborator list with that login added | n/a |

`P-RENDER` states the sanitizing rule for the render sinks and its one
exception, `code_block/1`. The app-wide strict CSP is a second, independent
layer: `default-src 'none'`, `script-src 'self'` with a per-request nonce,
and no `unsafe-inline` or `unsafe-eval`. A sanitizer bypass would still need
an inline `<script>` or event handler, which the browser refuses.
(`config.exs`) A prod build carries the strict policy on every route but one.
The library renders the OAuth consent screen. It replaces the header with
`frame-ancestors 'none'` and HTML-escapes each value it shows
(`ConsentRouter`, `ConsentView`). The relaxation for the `/dev/*` dashboards
lives in `VarselWeb.DevRouter`, which is not compiled (§5a).

### 6b. Delegated and inherited surface

**Policy: a vulnerability in a dependency is the dependency's vulnerability.**
Varsel does not re-export any dependency's API as its own security surface. A
bug inside a linked, vendored, or shelled-out-to dependency is reported
upstream. The only fix here is to update the dependency once a fix is
released. Patch status, pinning, and provenance are build hygiene, out of
scope.

**Using one wrongly is still ours.** The rule above covers a dependency
failing its own contract while Varsel used it as documented. A finding that
Varsel feeds a dependency something its documentation says not to, or skips a
check that documentation requires, is in model, and the fix is here.

For orientation only, these dependencies receive attacker-influenced input,
so an upstream bug in them is reachable through Varsel:

- `exgit`: git data from a case's `repo_url`.
- `mdex`: author markdown and CVE prose.
- `lumis`: the text of a fenced code block.
- `cvelint`, together with `exile`, which carries the record to it: any
  authenticated caller can hand `validate_cve_record*` an arbitrary
  `cve_json` (§4).
- `ash_authentication_oauth2_server`, together with `req`: they fetch the
  metadata document at whatever URL an anonymous caller presents as a CIMD
  `client_id` (§6).

`saxy` parses only catalog data from fixed hosts. It writes the feeds and the
sitemap as an encoder (`P-XML`).

---

## 7. Adversary model

**In scope:**

| Actor | Holds | Does not hold | Assumed to try |
| --- | --- | --- | --- |
| **Anonymous internet client.** The primary adversary for the read surface and the auth surface. | Every public route, and OAuth client registration. | Any non-public read. Any other write. | Reading unpublished records. Reaching a non-public address through the CIMD fetch. Redirecting a victim after sign-in. |
| **Authenticated user (no CNA role).** The primary adversary for report intake and the token/OAuth surface. | Everything the anonymous client can do. Submits vulnerability reports (arbitrary `report_json`), manages their own API keys, and has the other role-less rights of §2. | A role. A case that no assignment or list of theirs covers. | Privilege escalation to supporter/POC, reading other users' data (reports, cases, PII), forging another reporter's identity, storing more than the report bounds allow. |
| **Malicious / compromised supporter.** A CNA collaborator. | Opens cases. On assigned cases edits content, including `repo_url` to drive server-side git egress (§4), resolves proposals, reopens, and takes the next free CVE ID. | A case they are not assigned to. A way to promote or assign themselves. A named or withheld CVE ID. | To get each of those, and to abuse `repo_url` for SSRF-style egress. |
| **Malicious / compromised observer.** An authenticated user with no role whom someone has assigned to a case as an observer, or a POC has subscribed to a pre-disclosure list that holds it. | Reads that case, proposes changes to it, comments and reacts. | A direct write to the case. The resolution of a proposal. Any other case. | To get each of those. |
| **Malicious / compromised case maintainer or coordinator.** An authenticated user with no role, assigned to a case in that role. hex.pm names the maintainers of a reported package, and we store its assertion (§6). | On that case: edits content, resolves proposals, reports to GitHub and links, pulls and pushes the advisory, adds people in any case role, requests review, reopens. | A `repo_url`, or a proposal that sets one. Triage, closing, a CVE ID, approval, publication. Any other case. | To get each of those, and to add outsiders to an embargoed case. Adding people is a right of the role, and the case's other people see who joined. |
| **Byzantine OAuth client (MCP/GraphQL).** A registered OAuth 2.1 client. | Presents a bearer token, bounded by the token's resource and scope (`mcp` vs `gql`, enforced per surface) and the underlying user's role. | The other surface. More than the user's role. | To get each of those (`P-OAUTH-AUD`, Ash policies). |
| **Whoever controls a repository a case names.** The contents at that URL belong to whoever runs it, who need not hold a role here. | The repository contents that derivation reads. | The choice of which host is reached. That stays a POC/assignee action (§4). | Exhausting the deriving node with a hostile commit graph (bounded per derivation, `P-BOUNDS`), feeding `exgit` malformed git data (§6b), or moving release tags to change the affected versions a case derives. |
| **Whoever may comment on a linked GitHub advisory.** They need no account here. | The content of a comment that the poll stores on the case. | Anything beyond that comment. | Markup injection into the case page, or misleading the case's readers. |

**Explicitly out of scope:**

- **A POC.** The trusted CNA operator at the top of the trust model (§3). A
  malicious POC can publish to MITRE directly.
- **Anyone who controls the MITRE API, the GitHub or Hex.pm IdP, or the SMTP
  relay.** These are trusted integration partners, and compromising them is
  out of layer. Two consequences follow:
  - **A provider's `sub` is the account key** (`P-IDENTITY`). For Hex.pm that
    subject is the username. Hex.pm exposes no numeric id and offers no way
    to rename an account. If Hex.pm adds renaming or re-issues a deleted
    account's name, the new holder signs in as the original account, and the
    app cannot detect it. A report that rests on this provider property is
    escalated, not closed (§13).
  - **Email never selects an account** (`P-IDENTITY`). Neither provider's
    address is trusted as verified, so an address is only a notification
    target, and only while a linked identity still reports it (`P-MAIL`).
- **An attacker with database, host or private-network access.** Beneath the
  app's boundary (§3).
- **A holder of a hex.pm intake signing key.** The key set is trusted
  absolutely (§10 item 10).
- **A network attacker who can break TLS.** TLS is assumed intact (terminated
  at the edge). A network attacker who cannot break it is in scope and gains
  nothing.

There is no plugin author actor (no plugin surface) and no co-tenant actor
(single-tenant). Both are N/A, not in or out of scope.

---

## 8. Security properties the project provides

These properties are a delta from the BEAM/Ash baseline. The runtime and the
framework provide memory safety, type checking and default-deny
authorization, and this section does not restate them as Varsel claims. Every
property is claimed for a default build (`MIX_ENV=prod`). A build that ships
the mock login (§5a) provides none of the authorization properties.

**`P-AUTHZ`. Role-scoped authorization on every resource.**

Every action on a resource with an authorizer is policy-gated, and the caller
roles in §2 hold. §4 names the two kinds of resource without an authorizer.
Nothing runs with `authorize?: false`. Outside `test/` and `dev/`, the
`AshCredo.Check.Warning.AuthorizeFalse` credo check bans the flag
(`.credo.exs`), and app code carries no use of it. Internal operations run as
the `Varsel.Service` actors that the policies name (§4).

These mechanisms admit a system or a code path:

- The `AshObanInteraction` bypass admits Oban jobs.
- An `accessing_from` policy admits a write made through the owning
  resource's relationship.
- The AshAuthentication bypass admits the library's own calls on the account,
  token and OAuth resources.
- A `signal_in` check admits the listener of a named signal, which runs as
  the actor of the emitting action.
- A stamp in the private changeset context, paired with an actor rule, admits
  one nested step of an action that the actor may run.

No caller-supplied input sets the `ash_oban?` context or the `accessing_from`
provenance.

- *Violation symptom:* an actor performs an action, or reads a row or field,
  that §2 forbids. Examples: a supporter approves a case, an anonymous client
  reads a `draft` CVE, a non-POC reads another user's email.
- *Tier:* `security-critical` (auth bypass / privilege escalation for writes
  and lifecycle, information disclosure for cross-actor reads).

(all `policies do` blocks)

**`P-PUBLISH`. Publish authority is POC-only.**

Only a POC can:

- move a CVE toward MITRE (`request_publish`, `update`, `reject`),
- publish the enrichment of an upstream CVE (`publish_enrichment`),
- move a case toward publication (`approve`, `publish`),
- push a fresh render of a published case (`republish`). The case stays
  `:published` and skips review, so a POC can update the published record
  without a new approval.

The Oban worker actions that call MITRE (`:publish`, `:push_update`,
`mark_published`) are reachable only through the AshOban bypass, never from a
request.

- *Violation symptom:* a non-POC causes a write to MITRE or publishes an
  enrichment, or an un-approved case reaches `publishing`.
- *Tier:* `security-critical`.

(`cve_record.ex`, `case.ex`)

**`P-CVE-ID`. A CVE ID is taken once, and only while the case can still use it.**

`assign_cve_id` refuses a case that already holds an ID, and a case that is
published or closed. A reserved identifier therefore cannot be silently
consumed by a case that has no further use for it. The rule is an action
validation, so it holds for every caller: the console, GraphQL and MCP.

The assignment also binds to the current row. A write from a stale copy of
the case fails (§4) without consuming the reservation, so a lost race cannot
orphan a reserved ID out of the pool.

Closing a case returns its drafted ID to the pool unless the POC rejects the
ID. A POC returns a drafted ID by hand only when no case holds it.

- *Violation symptom:* a reserved ID is attached to a published or closed
  case, a second ID replaces one already assigned, a failed assignment leaves
  a reservation outside the pool, or an open case loses its ID to the pool.
- *Tier:* `correctness-only` (identifier waste and a misleading record, not a
  disclosure).

(`case.ex`, `cve_id_assignable.ex`, `assign_cve_record.ex`, `cve_record.ex`,
`handle_cve_record_on_close.ex`)

**`P-USER-PII`. Field-level PII redaction on `User`.**

A non-POC who reaches a `User` row through a permitted relationship sees the
attribution fields: `:name`, `:github_username`, `:hex_username`,
`:display_name`, `:avatar_url`, `:credit_name`, `:credit_organization` and
`:credit_display_name`. Usernames, the picture and the credit the user asked
for are public attribution: a credit renders them. `:notification_email`,
`:identity_emails`, `:role` and the notification settings are POC-or-self.
The avatar can confirm a guessed address for an account with no linked GitHub
(`D-AVATAR`). A person's case role is visible to everyone on the case, and
`coordinator` marks a POC or supporter. It does not say which of the two.

- *Violation symptom:* a non-POC reads another user's address or role.
- *Tier:* `security-critical`.

(`user.ex`)

**`P-CASE-ACCESS`. Case content is confined to the people on the case, and writing it additionally needs a role.**

Reading a case and all its child rows requires POC, a `CaseAssignment` for
that case, or a subscription to a pre-disclosure list that holds it. Editing
it requires POC, a supporter who is assigned, or its maintainer or
coordinator. §2 states what each role may do on a case. Each write below a
POC is refused before its hooks run, so a refused caller reaches no
provider, GitHub or repository (`works_case.ex`). Only a POC creates a list or a subscription, puts a case on a
list, or writes a selector list's patterns. No one grants themselves any of
these rights on a case that exists.

- *Violation symptom:* a supporter reads or edits a case they are neither
  assigned to nor subscribed to through a list. Or an observer or a list
  subscriber edits a case, accepts a proposal, or gains access to a case no
  assignment or list of theirs covers. Or a maintainer or coordinator sets a
  `repo_url`, accepts a proposal that sets one, triages, closes, or takes a
  CVE ID.
- *Tier:* `security-critical` (unpublished advisory content is embargoed).

(`case.ex`, `case_assignment.ex`, `proposal.ex`, `predisclosure/`)

**`P-OAUTH-AUD`. OAuth separation between surfaces.**

MCP and GraphQL are two protected resources, `<host>/mcp` and `<host>/gql`.
Each scope belongs to one resource, so the server issues no grant that spans
both. An access token names its resource in `aud`. A surface refuses a token
for the other resource, and a token without its scope (`mcp` or `gql`). The
websocket `/ws/gql` applies both checks too (§4). API keys are first-party
credentials and carry the user's own authority, so these checks apply to
delegated grants alone. A session token is not accepted as a bearer on
`/gql`, `/ws/gql` or `/mcp`. A token never exceeds the user's current
role.

- *Violation symptom:* a token issued for one surface is accepted on the
  other, or one grant covers both surfaces.
- *Tier:* `security-critical`.

(`oauth2_server.ex`, `oauth_bearer_auth.ex`, `graphql_socket.ex`)

**`P-SECRETS`. Credentials are stored hashed or encrypted, and kept out of logs and errors.**

Only a SHA-256 hash of an API key is persisted, and the plaintext is shown
once. Provider tokens are encrypted (§5). Token `jti` and key hashes are
`sensitive?`, which redacts them from errors and logs. Error redaction is on.
Phoenix filters credential parameters from the log. One part of the log is
outside this property: the crash report that the runtime writes for a failed
process can carry the argument values of the failing call.

- *Violation symptom:* a recoverable key or secret appears in the DB, a log,
  or an error response.
- *Tier:* `security-critical`.

(`api_key.ex`, `token.ex`, `config.exs`)

**`P-SESSIONS`. A user sees and ends their own sessions, and only their own.**

`/settings/account` lists the account's unexpired sign-in tokens and revokes
them individually or all but the current one. The `:list_sessions` policy
compares the requested subject to the actor's id, so a POC reaches another
user's sessions no more than a stranger does. The session making the request
is shown but never revocable, hand-made events included. Signing out revokes
the token. It does not only clear the cookie.

**Where this one is enforced is the exception to §4.** Revocation runs
through AshAuthentication's own token action, which takes a `jti` and revokes
it. On `Token` only the AshAuthentication bypass matches that action, so no
policy narrows it. The account page scopes it to the caller: the page refuses
any `jti` absent from the strictly-scoped list it just read. Five places
call this action, and none takes a `jti` from a caller unchecked:

- the account page, checked as above,
- sign-out, with the jti of the session making the request,
- account deletion and account merge, with every token of the account that
  goes away (only an operator at the release console merges accounts),
- the manual GitHub request's answer step, with the request's own one-time
  token (§4).

None is exposed over GraphQL, MCP or the JSON API. The revocation of an OAuth
refresh-token chain is a different path (`D-OAUTH`). A triager who checks this
property reads those call sites, not a policy. Any new caller of `revoke_jti`
would have to bring its own check.

**Revoking also closes the LiveViews that token opened.** Revocation
broadcasts a disconnect to the token's socket, and the socket closes. This
covers every caller that revokes a session token.

Each row records the user agent and IP it was created from. These are
personal data, readable by their owner alone. The row is kept until the token
expires and the expunger deletes it. An account deletion revokes the
account's tokens and does not delete their rows sooner. The audit trail (§4)
does not record these details. The address is resolved from
`x-forwarded-for` only when the peer is a trusted proxy
(`VarselWeb.Plugs.ClientIp`). A caller that reaches the endpoint directly is
recorded by its own address, whatever it puts in the header.

- *Violation symptom:* one user lists or revokes another's sessions. A
  revoked token still authenticates. A LiveView open under a revoked token
  keeps acting for it. Sign-in details are readable by anyone but their
  owner.
- *Tier:* `security-critical` (session-fixation-adjacent / PII disclosure).

(`token.ex`, `auth_controller.ex`, `revoke_tokens.ex`, `sign_in_details.ex`,
`record_sign_in_details.ex`, `client_ip.ex`, `account_settings_live.ex`)

**`P-RENDER`. Stored-content rendering is sanitized before display.**

Every markdown/HTML render sink passes through the ammonia allow-list before
`raw/1`: case and report markdown, CVE-record prose, and imported
`supportingMedia` HTML. The pass strips scripts, event handlers, dangerous
URLs and `style`, and keeps safe author HTML. It keeps only the classes that
the app's own renderer emits, per tag (§6a). One `raw/1` sink is outside that
pass: `code_block/1`, whose highlighter escapes its input (§6a).

An attached file never renders in the app's origin. It is served only as an
opaque download in a sandbox (§6a).

- *Violation symptom:* stored XSS, where content executes script in a
  viewer's session, or stored content draws its own layout over the page.
  An attached file that the browser renders or runs at our origin.
- *Tier:* `security-critical`.

(`markdown.ex`, `cve_view.ex`, `config.exs`, `attachment_controller.ex`)

**`P-XML`. The XML surfaces are structurally safe.**

The Atom and RSS feeds and the sitemap are built as an XML tree and handed to
an encoder (`Saxy`). No markup is concatenated anywhere in them. Every value
lands as a text node or an attribute and is escaped by construction. Their
links are `~p` routes resolved against the endpoint, so nothing from the
request reaches either document.

- *Violation symptom:* a value from a record or a request appears as markup
  in a feed or the sitemap, or either document fails to parse.
- *Tier:* `security-critical` (XML injection into a syndicated document).

(`feed_controller.ex`, `sitemap_controller.ex`)

**`P-INTAKE`. Report and comment intake is size-bounded, and rate-bounded below any CNA role.**

`report_json` is capped at a configurable serialized size, and an oversized
payload is rejected before persistence. Attached files are capped per file
and per comment or report. The database refuses a row past either cap, so
no path into the table skips them. A reporter with no role
(`role == nil`, which every fresh sign-up is) also gets a daily submission
allowance, counted per user. A user with no role gets a comment allowance,
with a smaller one for comments that carry files. `P-BOUNDS` lists the
values.

Each rate limit sits on its action, `:submit_report` or `Comment.post`, so
the form, GraphQL and MCP all draw from the same budget.
`:submit_from_github_advisory` draws from the report budget too. POCs and
supporters are exempt. The hex.pm path has no rate check.

The rate cap is an abuse mitigation, not a guarantee. The claim is that the
size check runs on every path into report intake, and the rate check on both
paths open to a user. The claim is not that the counter is exact. A
submission that slips past the cap, after a restart cleared the counters or
by racing two nodes, is not by itself a vulnerability. Report volume as a
route to denial of service is out of scope (§3).

- *Violation symptom:* an oversized `report_json` or attached file is
  persisted, or a role-less user submits or comments past the cap by a route
  that skips it. Such a route is a surface that reaches intake without the
  checks, not a counter reset.
- *Tier:* `security-critical` (storage).

(`report_json_size.ex`, `rate_limit_reports.ex`, `rate_limit_comments.ex`,
`attachment.ex`, `hammer.ex`)

**`P-CONTACT`. Contact details a report names are visible to POCs only.**

A case invite's `email` is a POC-only field. Anyone else on the case reads
the invite and its email status, never the address. A case that closes or
merges before acceptance withdraws its invites, and their addresses with
them.

Only the sending system's own actor names people at intake.

- *Violation symptom:* a non-POC reads a `case_invites.email` value, or a
  caller names people through `:submit_report`.
- *Tier:* `security-critical` (third-party PII disclosure).

(`case_invite.ex`, `take_report.ex`)

**`P-BROWSER`. CSRF, clickjacking and cross-origin hardening on the browser surface.**

The browser pipelines run `protect_from_forgery`. Responses carry
`x-frame-options: DENY` and `frame-ancestors 'none'`, a `permissions-policy`,
COOP `same-origin` and CORP `same-site`. CORP is dropped only for the public
JSON/feed data (`D-CORP`).

- *Violation symptom:* a cross-site POST is accepted, the app is framed, or a
  private response is fetched cross-origin.
- *Tier:* `security-critical`.

(`router.ex`, `security_headers.ex`, `public_resource.ex`)

**`P-EGRESS`. Git egress reaches only a public address, at the moment it connects.**

A `repo_url` is constrained to `https://` and to a host that resolves
publicly. The scheme rule rejects exgit's `file://` local-file read and
plaintext `http://`. The address rule rejects loopback, RFC 1918, link-local,
unique-local, CGNAT and other special-use ranges. The check runs when the URL
is saved, and again when the clone connects.

The clone re-resolves immediately before it connects and pins to what that
lookup returned. Redirects stay off. Pinning does not weaken TLS: the
hostname is still the name the certificate must match.

An address that carries an IPv4 address inside it (IPv4-mapped,
IPv4-compatible, 6to4, NAT64) is judged by the address it carries.

- *Violation symptom:* a clone connects to a loopback, RFC 1918, or other
  non-public address, or a pinned request accepts a certificate that does not
  match the named host.
- *Tier:* `security-critical` (server-side request forgery).
- *Bound:* the privilege to set `repo_url`, or to accept a proposal that
  sets one, is POC or assigned supporter (§4). The host may still be any
  public one (`D-PUBLIC-HOST`).

(`pinned_transport.ex`, `git_repo.ex`, `uri.ex`, `private_address.ex`)

**`P-NO-SHELL`. Nothing a caller supplies reaches a shell.**

The only subprocess is `cvelint`. It is executed directly with a fixed
argument list, and the record itself is written to its stdin. No
caller-supplied value is interpreted by a shell or used to build a path.

- *Violation symptom:* a caller-supplied string is interpreted by the shell,
  or reaches the subprocess as an argument and not on stdin.
- *Tier:* `security-critical` (command execution).

(`cvelint.ex`)

**`P-IDENTITY`. One provider cannot take over an account made with another.**

An identity is matched on `(strategy, sub)` and never on an email address. A
sign-in whose identity is unknown, but whose address another account's
identity already reports, is refused, not merged. A database exclusion
constraint enforces the same rule, so two concurrent callbacks cannot race
past the check. During a link, an identity that another account already owns
is refused as well. The last provider on an account cannot be unlinked.

- *Violation symptom:* signing in with provider B lands in an account created
  with provider A, or a link moves an identity between accounts.
- *Tier:* `security-critical` (account takeover).
- *Bound:* this rests on the provider's `sub` being stable and non-reusable.
  For Hex.pm it rests on Hex.pm offering no rename (§7).

(`resolve_oauth_identity.ex`, `user_identity.ex`)

**`P-EDIT-STATE`. Editorial state binds to the database row, not a caller's snapshot.**

Case content may change only in `:submitted`, `:triage`, `:draft` and
`:review`, or in `:approved` by a POC. The freeze is a policy that reads the
stored state, on the case and on every child row, so nothing past `:approved`
changes without a reopen.

The record rendered from that content is not frozen. A `republish`
(`P-PUBLISH`) publishes the current render, and a change to the rendering
code can change its substance, the affected versions included.

Every update on the three state-machine resources carries the optimistic lock
that §4 describes, apart from the six `Case` updates that §4 names. No
lifecycle decision or content edit can silently overwrite a newer row.

- *Violation symptom:* a non-POC changes an approved case, content changes
  past `:approved` without a reopen, or a write from a stale snapshot lands
  over a newer row.
- *Tier:* `security-critical` (integrity of the record behind a published
  advisory: review evidence and published content must not diverge).
- *Bound:* enforcement is per write against the current row. A child-row
  write that races the case's approval inside the same check-to-commit window
  can still land after it. That residue is accepted.

(`case.ex`, the case child resources' freeze policies, `cve_record.ex`,
`proposal.ex`)

**`P-IMPORT`. The scheduled MITRE import cannot overwrite local in-flight work.**

The catalog sweep writes only rows that are absent locally or sit in
`:reserved`, `:withheld` or `:published`. It never touches rows in `:draft`,
`:publishing`, `:pending_update` or `:rejected`. The condition is part of the
database upsert itself, so it holds even against a row that enters a
protected state mid-sweep.

- *Violation symptom:* an import replaces the state or `cve_json` of a row in
  a protected state.
- *Tier:* `security-critical` (silent loss of accepted editorial work).

(`cve_record.ex`)

**`P-RETURN`. Sign-in only ever returns to a path on this site.**

A `?return_to=` on a sign-in page is parked in the session and spent as a
redirect once the provider hands the user back. The value is attacker-set:
anyone can send a crafted sign-in link. It must therefore be an absolute path
that neither Elixir's `URI` (RFC 3986) nor the browser (WHATWG URL) reads an
origin from. A value that fails is dropped, not corrected, which leaves the
default `~p"/"`. Only the ways in may set it, so `/sign-out?return_to=`
cannot. The OAuth consent flow is a second writer of the same session key.
It parks the path and query of its own `/oauth/authorize` request
(`ConsentRouter`).

- *Violation symptom:* signing in redirects to another origin, or a header is
  split by a CR/LF in the value.
- *Tier:* `security-critical` (open redirect: phishing and OAuth-flow abuse).

(`return_path.ex`, `sign_in_path.ex`, `auth_controller.ex`)

**`P-MAIL`. Email carries no case content, and a notification goes only to an attested address.**

A notification email holds the event kind and a link to the authenticated
console. An invite email holds the invited handle and a sign-in link. A
user's notification address is one that a linked identity reports. An
identity change that leaves it unattested moves it to an address a remaining
identity reports, or clears it (§7). Such a change is a provider that reports
a new address, or an unlink.

- *Violation symptom:* an email contains case or report content, or a
  notification goes to an address that no linked identity of the account
  reports.
- *Tier:* `security-critical` (disclosure of embargoed content, or mail to a
  stranger).

(`emails.ex`, `reconcile_user_notification_email.ex`)

**`P-BOUNDS`. Each guardrail bounds a single operation.**

None of the guardrails below bounds how many operations an actor starts
(`D-VOLUME`, `D-ROWS`, `D-TRAFFIC`). The values are the current ones, and
they are tuning knobs. A report turns on a bound being absent or ineffective,
not on its exact number.

| Guardrail | Bound |
| --- | --- |
| Derivation server, per clone, refresh or refetch | killed after 5 min |
| Derivation server, memory | killed past 512 MiB of heap and binaries |
| Derivation server, per repository | 900 s TTL |
| Commit-graph walk | 250k commits |
| Orphaned Oban jobs | `Lifeline` rescue at 30 min |
| `report_json` | 256 KiB, configurable |
| Report and advisory submissions, role-less user | 25 per 24 h, together |
| Comments, role-less user | 15 per 15 min, and 10 with files per hour |
| Attached file | 1 MiB each, 8 MiB per comment or report, 10 files per action |
| Multipart body on `/gql` | 10 MB |
| `cve_json` given to a validation action | 1 MiB |
| `cvelint` run | 2 s, and a 1 MiB report |
| hex.pm lookups, per validation | 20 package names, 5 s per request |
| Stored strings, lists and caller-written maps | a length, item-count or encoded-size constraint on each, enforced by the `UnboundedAttribute` credo check |

- *Violation symptom:* an operation outruns its bound, or a bound the table
  claims is absent.
- *Tier:* `security-critical` (DoS).
- *Threshold:* a single request that outruns its bound is a bug. Volume
  across many requests is not (§3).

### Worked routing examples

| Reported | Sink | Attacker needs | Routes to | Licensed by |
| --- | --- | --- | --- | --- |
| An anonymous client reads a CVE record that is still a draft | The CVE read action | Nothing | `VALID` | `P-AUTHZ` |
| A token issued for the MCP surface is accepted on `/gql` | `/gql` | An OAuth client with a user's MCP grant | `VALID` | `P-OAUTH-AUD` |
| The server fetches any public git host that a case names | `repo_url` | POC or assigned supporter | `BY-DESIGN: property-disclaimed` | `D-PUBLIC-HOST` |
| A staging build made with `MIX_ENV=dev` lets anyone sign in as a POC | Mock login | Nothing | `OUT-OF-MODEL: non-default-build` | §5a |

---

## 9. Security properties the project does *not* provide

- **`D-VOLUME`. No general rate limiting at the application layer.** Search
  queries (full-text `tsquery`), read endpoints, every write other than
  report submission and comments below a CNA role, and both of those by
  roled users are not rate-limited in-app. Volume-based DoS is out of
  scope (§3).
- **`D-ATTACHMENT`. Attached files are not inspected.** Nothing scans a file
  for malware or checks its declared content type against its bytes. A file
  is whatever its uploader sent, as trustworthy as they are. The UI warns
  before each download, and the download never renders in our origin
  (`P-RENDER`). An MCP resource keeps the declared type only when it is an
  inert one (§6a). A report that a harmful file can be attached and downloaded
  describes this, not a defect.
- **`D-OUTBOUND`. Outbound effects are not transactional.** Nothing rolls
  back an effect that already left the machine. The publish workers retry
  (three attempts), so a retry after a partial failure can repeat a request
  MITRE already saw. This is accepted. A report that a rolled-back publish
  still reached MITRE describes this, not a defect. (`cve_record.ex`,
  `mitre_cve_api.ex`)
- **`D-PUBLIC-HOST`. No allowlist on which public host `repo_url` may name.**
  `P-EGRESS` constrains `repo_url` to `https://` and to a public address.
  Beyond that the host is unrestricted, since a public self-hosted forge is a
  supported source. Derivation clones any public https host that a POC or
  assignee names. Credentials in the URL (`https://user:token@host/…`) and
  non-standard ports are accepted too.
- **`D-AT-REST`. Stored content is not sanitized at rest.** `P-RENDER`
  sanitizes at each render sink, not on the way into the database. A consumer
  that reads case markdown or `supportingMedia` HTML from the JSON API gets
  the author's original, and owns its own escaping (§10).
- **`D-AVATAR`. A user's identity is not treated as secret from other
  users.** Whoever can read a user row sees the display identity: name,
  provider usernames, avatar (`P-USER-PII`). An account with no linked GitHub
  gets a Gravatar avatar keyed on the MD5 of its notification address, so a
  viewer can test a guess at that address against it. This is deliberate.
- **`D-TRAFFIC`. Nothing bounds how much outbound traffic a caller can
  drive.** The validation actions reach hex.pm, derivation reaches a case's
  `repo_url`, and an anonymous authorization request reaches its CIMD
  `client_id` URL. None is rate-limited in-app, so Varsel can be used to push
  volume at a third party. `P-BOUNDS` limits a single request, not how many
  are made.
- **`D-ROWS`. Nothing bounds how many rows a caller can create.** API keys
  and sessions have no per-user cap, and an anonymous caller creates OAuth
  client rows through registration. `P-BOUNDS` caps the size of what is
  stored, never the count (§6, contract dimensions).
- **`D-OVERRIDE`. `cna_override` is an intentional escape hatch, not a
  validated surface.** A POC or an assigned supporter can override any
  rendered CNA field through a merge patch. Correctness of the result is
  their responsibility.

**False friends: features that look like a security boundary but are not.**

- **`D-STAGING`. MITRE's staging endpoint (`cveawg-test`) is not a sandbox.**
  It is a shared, real remote system, and a publish against it mutates a real
  record. The pipeline has no in-app dry-run, so no configured endpoint is a
  safe rehearsal target. (`mitre_cve_api.ex`)
- **`D-ROBOTS`. `TEST_DEPLOYMENT`'s `robots.txt`/noindex is an indexing hint,
  not access control.** It does not restrict who can read the instance.
- **`D-CORP`. CORP being dropped on the JSON/feed endpoints is intentional
  openness, not a missing header.** Those responses are public data meant to
  be fetched cross-origin. (`public_resource.ex`)
- **`D-WS-LOGIN`. `/ws/gql` authenticating a connection is not the router
  doing it.** The socket enforces the login requirement in its own
  `connect/3`, not through the `:graphql` pipeline (§4).
- **`D-LINK`. The account-link confirmation is the provider's consent screen,
  not ours.** Starting a link redirects straight to the provider. There is no
  in-app confirmation step, and the existing session is not re-authenticated
  before a new sign-in path is added to the account. The marker that names
  the account has no expiry. A link abandoned at the provider leaves it in
  the session, so the next sign-in in that browser is still treated as a link
  to the same account. The marker names the account by id, so it works after
  the session that set it has expired or been revoked. It is cleared on
  success and on failure.
- **`D-HANDSHAKE`. A credential on `/ws/gql` is not hidden from the edge.**
  The API key or OAuth token travels in the connect params of the websocket
  handshake, which are part of the request URL. The application log filters
  both params, `api_key` and `token` (`P-SECRETS`). The edge proxy in front
  of the app sees them.

**Well-known attack classes for this category, and what bounds them:**

- **`D-OAUTH`. OAuth 2.1 / DCR / CIMD abuse.** Client registration is open,
  by dynamic registration or by a metadata-document URL. A Byzantine client
  can register, and scope and role enforcement bound what it can do.
  (`oauth2_server.ex`)

  What a user's consent gives a client:
  - A scope covers a whole surface. A POC who consents to an MCP client hands
    it each MCP tool the POC may run, publishing and role changes included.
  - The consent is stored per client and scope. A later authorization for the
    same pair issues a code with no consent screen.
  - An access token lives 1 hour and a refresh token 30 days. The token never
    exceeds the user's current role (`P-OAUTH-AUD`).

  What a user can revoke:
  - A user sees the clients that hold access for them on the account page,
    and revokes one there. That ends its refresh tokens, its consent and its
    pending codes for that user alone.
  - `/gql`, `/mcp` and `/ws/gql` refuse an access token whose refresh-token
    chain is revoked. The revoke therefore takes effect on the client's next
    request, and it closes the GraphQL sockets that the chain opened.
  - A revoke at `/oauth/revoke` and refresh-token reuse detection have the
    same effect.

  The remaining gap: an access token with no chain works until it expires. A
  client registered without the refresh grant gets such tokens.

---

## 10. Downstream responsibilities

"Downstream" means the CNA operator or deployer. For item 12 only, it means
anyone who consumes the JSON API.

1. **Set `TEST_DEPLOYMENT=false`** on the real production instance. The
   default is `true`, which noindexes the site (§5a).
2. **Always build releases with `MIX_ENV=prod`.** It is the single control
   that keeps the `/dev/*` tooling and the mock login out of the build. Any
   other env ships an unauthenticated POC sign-in and the dashboards' relaxed
   CSP (§5a, §6a). Do not add `dev/` to `elixirc_paths/1` for other
   environments. Do not move those routes into `VarselWeb.Router`. Do not
   widen the `Mix.env/0` condition on the `mock` strategy of
   `Varsel.Accounts.User`. Verify that the built release exposes no `/dev/*`
   route and no `/auth/user/mock/*`.
3. **Terminate TLS at the edge and forward the scheme.** The app relies on
   the proxy to set a truthful `x-forwarded-proto` (§5). A proxy that lets a
   client spoof it to `https` would defeat the redirect. `x-forwarded-for` is
   read only from a peer in the private ranges (`P-SESSIONS`). A deployment
   fronted from a public address must name that address in the `:proxies` of
   `VarselWeb.Plugs.ClientIp`, or every request is recorded as coming from
   the proxy.
4. **Set `PHX_HOST` to the public host name.** Sockets, OAuth tokens and
   the hex.pm intake audience are checked against it (§5a).
5. **Run the machines as one cluster.** Set `DNS_CLUSTER_QUERY` and one
   `RELEASE_COOKIE` for all of them. Revocation disconnects, the report rate
   limit and the hex.pm replay check reach only the nodes in the cluster
   (§5).
6. **Keep every secret out of source and rotate on schedule.** The secrets
   are the MITRE, GitHub, Hex.pm and SMTP credentials, `SECRET_KEY_BASE`,
   `TOKEN_SIGNING_SECRET`, `OAUTH2_SIGNING_SECRET` and `RELEASE_COOKIE`. A
   `RELEASE_COOKIE` rotation restarts every machine, because all of them need
   the same one (item 5). `CLOAK_KEY` is a secret too, and it does not rotate
   without loss. The vault has one key and no retired key, so a new key makes
   the stored provider and installation tokens unreadable.
7. **Grant the POC role deliberately.** The first one is granted from a shell
   on the release (§2), so whoever holds that access decides who starts with
   it. A POC grants every later role in the app. (`release.ex`, `user.ex`)
8. **Treat `repo_url` on cases as a trusted-egress control.** Assign a
   supporter to a case only if you trust them to set outbound clone targets.
   The app keeps that egress on public addresses (`P-EGRESS`) and allows any
   public host (`D-PUBLIC-HOST`). Restrict the hosts at the network layer if
   that matters.
9. **Do not publish from a non-production instance** and expect a sandbox.
   The test MITRE endpoint is a shared, real remote system (`D-STAGING`).
10. **Pin `HEX_INTAKE_JWKS` to hex.pm's public keys, and nothing else.** The
    key set is the only thing that separates a real submission from a forged
    one, and it is trusted absolutely. Any key in it can create reports that
    name arbitrary people, and can clear the contact details of anyone hex.pm
    named. Unset, the endpoint accepts nothing. Rotation is manual on both
    sides. hex.pm must also be pointed at the same URL that this deployment
    serves, since the token's audience is checked against it (§4).
11. **Keep `HEX_SIGNING_KEY` to this deployment, and pin only its public
    half at hex.pm.** hex.pm answers any request signed with that key with
    the primary email address of the named account, hidden or not. Whoever
    holds the key can therefore ask for any hex.pm user's address. Unset, the
    lookup fails closed. Rotation is manual on both sides, as for item 10.
    `mix generate_hex_service_key` makes a pair. The public half goes into
    hex.pm's pinned set under a new `kid` before the old one leaves it.
12. **API consumers: escape the markdown and HTML fields before rendering
    them.** The JSON API serves stored author content as written
    (`D-AT-REST`).

---

## 11. Known misuse patterns

- **Treating any configured MITRE endpoint as a sandbox.** *What it looks
  like:* pointing `MITRE_CVE_API_BASE_URL` at staging and running a publish
  to "test" the flow. *Why unsafe:* the publish pipeline has no dry-run.
  Every publish leaves the machine and mutates a real record at whichever
  endpoint is configured (`D-STAGING`). *Instead:* exercise the flow against
  a mocked MITRE client. The lifecycle up to `approved` never calls MITRE.
- **Pointing `repo_url` at an internal host (blocked).** *What it looks
  like:* a case editor tries to aim server-side egress at an internal
  service. *Why unsafe:* it would reach hosts behind the app's network
  boundary. *Blocked by:* the https-only constraint and the public-address
  check (`P-EGRESS`, `KNF-SSRF`), on top of the POC/assignee privilege bound
  (§4).
- **Treating a supporter as low-trust.** *What it looks like:* assigning a
  supporter to a case as if the role were read-only. *Why unsafe:* an
  assigned supporter can read embargoed advisory content, add people to the
  case and drive git egress. *Instead:* treat assignment as a meaningful
  grant.

### 11a. Known non-findings (recurring false positives)

Each Sobelow or credo suppression is documented at the suppression site: an
inline `sobelow_skip` with a reason, plus `.sobelow-skips` and
`.sobelow-conf`. A triager who hits one of those flags sees the justification
there.

| ID | Reported as | Why it is not a finding |
| --- | --- | --- |
| `KNF-ROUTER` | "Route X has no authentication check." | No route does. The router resolves an actor and stops. The policy on the first action the page runs is the check (§4). |
| `KNF-EMPTY` | "Reading resource X as an anonymous caller returns success." | For a filter-scoped resource it returns `{:ok, []}`: success with no rows, which is how an Ash filter policy denies (§4). A finding only if rows come back. |
| `KNF-AUTHORIZE-FALSE` | "`authorize?: false` appears in the code." | Only under `test/` and `dev/`, which a `prod` build does not compile. App code carries none (`P-AUTHZ`). |
| `KNF-CVELINT` | "The `cvelint` call passes user input to an external program." | The binary is executed directly, with no shell and a fixed argument list. The record reaches it on stdin, not as an argument (`P-NO-SHELL`). |
| `KNF-SSRF` | "`Exgit.clone(repo_url)` is an SSRF sink." | Constrained to https and a public-resolving host, pinned at connect (`P-EGRESS`). The residual reach to public hosts is deliberate (`D-PUBLIC-HOST`) and needs POC/assignee privilege (§4). |
| `KNF-RESOLVE` | "A supporter can resolve proposals like a POC." | Accepting or declining a proposal on an assigned case is intended supporter authority. Assignment is the grant (§2, §11). |
| `KNF-AVATAR` | "An avatar URL exposes the MD5 of a user's email." | Known and accepted (`D-AVATAR`). The hash confirms a guessed address to someone who can already read that user's row. |
| `KNF-STALE` | "A concurrent edit fails with a stale-record error." | The optimistic lock doing its job (§4). Not a data race: the lock is what prevents one. |
| `KNF-MANUAL-TOKEN` | "The manual-request token lets its holder act as the POC." | It authorizes the two steps of one request, and it cannot stand in for a session (§4). |
| `KNF-HIGHLIGHT` | "`code_block/1` passes highlighter output to `raw/1` without the sanitizer." | The highlighter escapes its input, so a payload renders as inert text (§6a, `P-RENDER`). |
| `KNF-API-MARKDOWN` | "Markdown from the JSON API is not escaped." | Sanitization runs at each render sink, not at rest (`D-AT-REST`). Escaping is the consumer's obligation (§10 item 12). |

**An entry here describes an outcome, not a promise to disregard the
evidence.** Each entry says what the code does and why the flag is expected.
A report that demonstrates that the stated control does not hold is `VALID`,
not `KNOWN-NON-FINDING`. Examples: a caller string that reaches a shell, an
anonymous read that returns rows. Match on the behaviour, not on the shape of
the report.

---

## 12. Conditions that would change this model

- Adding a **plugin/extension/webhook** surface, or any dynamic code or tool
  loading (§2).
- Making Varsel **multi-tenant** or self-hostable by third-party CNAs.
- Accepting a **new attacker-controllable input** that reaches a subprocess,
  a network egress, or an unsafe render sink. In particular: any new consumer
  of `report_json` beyond the triage UI, or any new `unsafe: true` render
  path.
- **Taking on volume-based DoS as a goal**: adding in-app rate limiting to a
  surface beyond report submission and comments, or otherwise defending request volume in
  the application and not at the edge. That moves the surface out of §3 and
  into a §8 property.
- **Adding a GraphQL subscription.** A subscription puts pushed data on a
  transport whose authentication is written by hand (§4, `D-WS-LOGIN`).
- **Adding a third login provider**, or changing what a provider's `sub`
  means. Account identity rests on that value being stable and non-reusable
  (`P-IDENTITY`, §7).
- **Giving `CveValidation` a policy**, or adding another resource with no
  policy authorizer. The login gate on `/gql` and `/mcp` is currently the
  only thing that scopes those actions (§4).
- **Exposing a paper-trail version resource** on any surface. The absence of
  a surface is all that keeps those rows private (§4).
- Opening any **currently-public read** to more data, or any
  **currently-POC-only** action to supporters.
- Adding another **build-gated authentication or authorization bypass** like
  the mock login (§5a), or making an existing one reachable in a `prod`
  build, by runtime flag or by compiling `dev/` into it.
- Removing a resource's strict `actor_present()` policy, or adding a private
  resource without one. The check turns an anonymous request into a refusal
  instead of an empty result (§4).
- **Widening a policy's condition past reads**: a `policy always()`, or an
  `action_type` list that picks up writes (§4).
- Adding a state-machine resource or update action **outside the
  optimistic-lock pattern**, exempting one from it beyond the ones §4 names,
  or **widening the import's upsert condition**. Each reopens a class that
  `P-EDIT-STATE` (stale write) or `P-IMPORT` (import overwrite) closes.
- **Adding an update to `Case`, `CveRecord` or `Proposal` that no policy
  names.** The state-machine policy grants it to everyone (§4).
- Re-introducing a **route-level role gate** in the router. The model rests
  on exactly one place that decides (§4). A second one can drift from the
  policies.
- **Widening what a manual-request token reaches**: a longer life, a second
  use, or a step beyond the request's own body and answer. The token is the
  whole of the authorization on `/api/github/manual` (§4).
- **A new builder of a service actor outside the subsystem it names.** The
  policies that name a system rely on its `Varsel.Service` actor coming only
  from that subsystem. §4 names the one actor that has several builders.
- **Exposing BEAM distribution beyond the private 6PN segment**, or
  clustering across a boundary the org does not control. The §3 exclusion
  assumes that port is unreachable.
- A report that **cannot be routed** to a §13 disposition, which is a
  `MODEL-GAP`. Add the property to §8 or §9. Do not make an ad-hoc call.

---

## 13. Triage dispositions

| Disposition | Meaning | Licensed by |
| --- | --- | --- |
| `VALID` | Violates a §8 property through an in-scope §7 adversary and a §6 input. | §8, §6, §7 |
| `VALID-HARDENING` | No §8 property is broken, but a §11 misuse is easy enough to warrant hardening. Fixed at maintainer discretion. | §11 |
| `OUT-OF-MODEL: trusted-input` | Requires control of an input that the model marks trusted at that privilege. | §6 |
| `OUT-OF-MODEL: adversary-not-in-scope` | Requires POC privilege, DB/host or private-network access, a TLS break, a hex.pm intake key, or control of MITRE/GitHub/Hex.pm/SMTP. | §7 |
| `OUT-OF-MODEL: unsupported-component` | Lands in the `/dev/*` tooling, or in the mock login (`/auth/user/mock/*`). | §3 |
| `OUT-OF-MODEL: non-default-build` | Manifests only in a release built from a non-`prod` `MIX_ENV` (which ships `dev/`). | §5a |
| `OUT-OF-MODEL: dependency-contract` | The root cause is inside a dependency that Varsel used as documented. Reported upstream. Varsel ships the fix by updating the dependency. | §6b |
| `BY-DESIGN: property-disclaimed` | Concerns a §9 disclaimed property or a §3 non-goal. Per-operation bounds (`P-BOUNDS`) still apply. A report that one is missing or ineffective is not this. | §9, §3 |
| `KNOWN-NON-FINDING` | Matches a §11a recurring false positive. | §11a |
| `MODEL-GAP` | Routes to none of the above. Triggers a §12 revision. | §12 |

**Precedence. The first rule that matches wins:**

1. An exact §11a match → `KNOWN-NON-FINDING`. A report that demonstrates
   that the stated control fails is not a match.
2. Behaviour of the `/dev/*` tooling or the mock login →
   `unsupported-component`.
3. An unsupported build or configuration → `non-default-build`.
4. Conformant use of a dependency that broke its own contract →
   `dependency-contract`.
5. Control of an input at too low a privilege → `trusted-input`.
6. An excluded capability → `adversary-not-in-scope`.
7. A disclaimed property or a non-goal → `BY-DESIGN: property-disclaimed`.
8. A violated §8 property → `VALID`.
9. No conclusion → `MODEL-GAP`.

**Three notes on the order:**

- **Dev-only code routes two ways.** If the report turns on that code being
  present in a production build, it is `non-default-build`, whatever the code
  then does. If it turns on how that code behaves where it does belong, it is
  `unsupported-component`.
- **A `repo_url` report turns on how the host resolves**, never on how the
  name looks. If the host resolves privately, the report is
  `KNOWN-NON-FINDING` (`KNF-SSRF`): the check already rejects it. If the host
  resolves publicly, the report is `BY-DESIGN` (`D-PUBLIC-HOST`). A report
  that gets a clone to reach a private address, by rebinding or otherwise, is
  `VALID` against `P-EGRESS`.
- **A wrong-actor report turns on which policies match the action** (§4), not
  on the framework's default. Read them. A matching policy that grants what
  the §2 caller roles do not is `VALID`.

**Escalate rather than close when a claim rests on somebody else.** One claim
here holds only while something outside this codebase does: that a login
provider keeps a subject stable and non-reusable (§7). A report that argues
this no longer holds is escalated to the maintainers, not closed against the
reporter. Record the disposition for tracking, and answer the reporter as an
open question.
