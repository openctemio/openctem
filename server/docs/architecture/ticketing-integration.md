# Ticketing Integration (Jira) — Mobilization

> **Status**: **Bidirectional status sync functional** (per-tenant, opt-in).
> Create + inbound + outbound all work; configurable mapping per integration.
> Provider abstraction (ServiceNow/GitHub) is designed in
> [RFC-006](../rfcs/RFC-006-ticketing-provider-and-mapping.md) /
> [RFC-006 Phase 3](../rfcs/RFC-006-phase-3-bidirectional-sync.md).
> Ticketing is the CTEM **Mobilization** pillar.
> Ticket links live in `ticket_links` (one row per finding or task ↔ issue,
> with the owning integration, the issue key and a state); the ticket paths
> move onto it from the `findings.work_item_uris` strings (display only).
> Field and status mapping profiles per destination and object (finding or
> task) are described in [ticket field and status mapping](ticket-field-mapping.md)
> ([RFC-097](../rfcs/RFC-097-ticket-field-mapping.md)). A profile created from a
> preset is fitted to the project's create screen: preset rows for fields the
> screen lacks are left out with a note, and required fields with a clear name
> (English or Vietnamese) are filled in and marked suggested
> ([fitting a draft](ticket-field-mapping.md#fitting-a-draft-to-the-create-screen)).

## Overview

OpenCTEM links findings to external tickets and keeps status in sync **both ways**:

- **Create** a Jira ticket from a finding (`POST /api/v1/findings/{id}/create-ticket`)
  into the tenant's **default project** (or an explicit `project_key`); the
  project picker is fed by `GET /api/v1/integrations/jira/projects` (the default
  connection); the settings dialogs of a connection use
  `GET /api/v1/integrations/{id}/jira/projects`.
  The Create ticket dialog reads `GET /api/v1/findings/{id}/ticket-options`
  first ([spec](../specs/ticket-options.md)): the destination the rules choose,
  the other projects tickets go to, the tickets the finding has, and the fields
  the chosen destination would receive. It needs `findings:write`, sits behind
  the finding's data scope, asks no tracker, and names only projects tickets go
  to already. It resolves the destination and renders the mapping with the code
  of the create (`resolveDestination`, `RenderOutbound`), so what is shown is
  what is sent. A mapping that only logs shows the full text, because the create
  then sends the built-in ticket. The outbound gate refuses in both places.
- **Link / unlink** an existing ticket to a finding. Linking is limited to
  the projects the organization configured for ticketing (default project,
  routing rules, mapping profiles); the issue's current project is checked
  after the tracker resolves the key, so a moved issue cannot slip through.
  Linking needs `findings:fix_apply` in addition to `findings:write`: moving
  a linked issue to Done is a fix claim, which a member without
  `findings:fix_apply` could not make directly. Unlinking needs the same two
  permissions as linking.
- **Task issues** (one issue per remediation task): `POST /api/v1/remediation/tasks/{task_id}/ticket-links`
  creates the task's issue (title, fix, finding count, deadline, link back; no
  finding details) in a configured project; the task ticket controller then
  moves it with the task's state and comments every move with the progress;
  Done on the issue is a fix claim for the task's open findings (RFC-098 §9).
- **Inbound** (`POST /hooks/jira-integrations/{integration_id}`): a Jira status
  change updates the finding status (and can trigger a verification scan).
  With a published mapping profile for the issue's project, its inbound
  rules decide (RFC-097): Done is a fix claim, "Won't Do" opens a pending
  risk-acceptance request (four-eyes, requested by the `ticket` actor), and
  nothing from a ticket ever closes a finding. The
  URL names one Jira integration (one tenant); the delivery must carry Jira's
  `X-Hub-Signature: sha256=<HMAC-SHA256 of the raw body>` under that
  integration's own secret (stored encrypted in the integration metadata,
  generated or entered in the settings page, shown once, never returned).
  Replays are refused by body hash and by delivery id
  (`X-Atlassian-Webhook-Identifier`), kept 24 h in Redis and released when
  processing fails (so Jira's retry is processed; no store means 503) and by the payload `timestamp` (at most one
  hour old). Per-IP and per-integration rate limits sit in front of the
  secret lookup. Secret routes: `GET /api/v1/integrations/{id}/jira-webhook`
  (URL, whether a secret is set), `POST .../jira-webhook/secret/rotate` and
  `PUT .../jira-webhook/secret` (`integrations:manage` plus step-up); each
  change is a Critical `integration.webhook_secret_rotated` audit entry
  without the secret.
- **GitHub inbound** (`POST /hooks/github-integrations/{integration_id}`): same
  model per GitHub integration (its own secret, `X-Hub-Signature-256`, replay
  keys by body hash and delivery id, mandatory store, repository bound to the
  integration's organization). An issue closed as completed is a fix claim, as
  not planned a pending risk-acceptance request, as duplicate nothing; reopened
  is in progress. See `github-issue-ticketing.md`.
- **Outbound** (RFC-006 Phase 3): a finding status change in OpenCTEM transitions
  the linked Jira issue to match. **Opt-in per connection**
  ([switches](#what-is-written-to-existing-tickets), default off).

A finding ↔ ticket link is a `ticket_links` row (integration, issue id and
key, state) and, for display and the inbound lookup, the issue's browse URL in
`finding.WorkItemURIs()`.

## Flow

Behaviour is the same in v0.19.1 and on develop (no change to these paths
since that release).

### Create a finding issue

```mermaid
sequenceDiagram
  autonumber
  box Platform (tenant from the session)
    participant H as JiraWebhookHandler.CreateTicket
    participant G as jira.PolicyGate
    participant S as jira.SyncService
    participant E as ticketing.EgressGate
    participant R as IntegrationClientResolver
  end
  box Tracker
    participant J as Jira REST v2
  end
  H->>G: ManualCreate(in, confirm) after findings:write + data scope guard
  G->>R: clientFor(tenant, integration_id or default)
  R-->>G: client of a connected integration (AES-GCM credentials decrypted)
  G->>G: LockFinding advisory lock (8 per process, 2 per tenant, wait 2 min)
  G->>G: Policy.Evaluate below and no confirm: 409 TICKET_BELOW_THRESHOLD
  G->>S: CreateTicketFromFinding(in)
  S->>E: Check(tenant, route, finding)
  E-->>S: refused: 403 TICKET_EGRESS_REFUSED with reason
  S->>S: project: request, else RouteFor(routing), else project_key, else 400
  S->>S: work_item_uris has /browse/PROJECT- : return it
  S->>J: GET /rest/api/2/search/jql labels = openctem-ref-id (findMarked)
  alt marker of this object, kind and integration found
    J-->>S: adopt that issue
  else none
    S->>J: POST /rest/api/2/issue (profile fields or built-in, marker property)
    J-->>S: key, id, browse URL
  end
  S->>S: recordCreatedLink (ticket_links) and UpdateWorkItemURIs
  G->>G: clear the hold, unlock
  H-->>H: 201, audit ticket.created_below_threshold when confirmed below
```

- The automatic path (`workflowJiraTicketAdapter` in `internal/server/services.go`)
  calls `PolicyGate.AutoCreate` with `ticketing.RouteAutomation`: below the
  policy or over `daily_cap` it writes a hold and the step succeeds with
  `held: true`; a failed create releases the day's slot and fails the step
  (only the release job writes `create_failed` holds). See
  [ticket create policy](ticket-create-policy.md).
- GitHub (`provider: "github"`) goes to `ticketing.GitHubTicketService`
  instead, with no create policy. See
  [GitHub issue ticketing](github-issue-ticketing.md).

### Inbound Jira delivery

```mermaid
sequenceDiagram
  autonumber
  participant J as Jira
  box Platform (public route, no session)
    participant L as Rate limiters
    participant H as JiraWebhookHandler.IncomingJiraWebhook
    participant I as IntegrationService.VerifyJiraDelivery
    participant D as Redis delivery guard
    participant S as jira.SyncService
    participant V as VulnerabilityService.ApplyTicketStatus
  end
  J->>L: POST /hooks/jira-integrations/integration_id
  L->>H: per IP 50/s burst 500, per URL 20/s burst 200
  H->>H: body at most 2 MiB
  H->>I: GetByID (unscoped by design), provider jira, not disabled
  I->>I: X-Hub-Signature sha256 HMAC of the raw body, constant time
  I-->>H: tenant of that integration, or 401 (one message)
  H->>H: organization access gate (suspended: refused)
  H->>H: payload timestamp at most 1 h old, 5 min skew
  H->>D: FirstDelivery body-sha256 and X-Atlassian-Webhook-Identifier, 24 h
  D-->>H: seen: 200 and ignored. Store down: 503
  H->>S: HandleDelivery(tenant, integration, payload)
  S->>S: switch off: remember the time only, 200
  S->>S: lock the ticket, entry handled or older than a handled one? our own move?
  S->>S: RecordExternalChange, RecordTrackerHistory, then HandleJiraWebhook
  S->>S: campaign epic? HandleEpicStatusChange and stop
  S->>S: inboundProjectAllowed, profile intent or StatusInbound map
  S->>V: linked finding ids (ticket_links by issue id then key, work_item_uris, task members, max 500)
  V->>V: WithTicketInbound ctx, TicketPath legal steps, BulkUpdateFindingsStatus
  V-->>S: applied, unchanged, refused
  S->>S: postFixHook per fix claim (proof of fix)
  S->>J: one refusal comment per issue, status and body per hour
  H-->>J: 200. Failure: keys released, 500, Jira retries
```

### Outbound status push

```mermaid
sequenceDiagram
  autonumber
  box Platform
    participant V as VulnerabilityService status write
    participant T as durable_jobs
    participant C as DurableJobsController
    participant S as jira.SyncService
  end
  participant J as Jira
  V->>V: ticketSyncCtx: linked finding and ctx not TicketInbound
  V->>T: jira_status_sync and github_status_sync rows in the status write's tx
  C->>T: claim (lease 2 min, run timeout 1 min)
  C->>S: SyncFindingStatus(tenant, finding)
  S->>S: statusPushAllowed (egress gate, RouteStatusSync)
  S->>S: published profile? runStatusPath. Else SyncEnabled and status_outbound target
  S->>J: GET issue status. Already at target: done
  S->>J: transitions then POST transition, or a comment when none reaches it
  alt error
    C->>T: retry 30 s doubling to 1 h, 8 attempts. Permanent(): buried at once
  end
```

## Per-tenant client resolution

Ticketing builds a Jira client **per tenant** from that tenant's integrations
— there is no single global Jira client. A tenant may connect several Jira
integrations (two sites, or Cloud and Data Center), so every call names the
integration it acts on:

| Call | Integration |
|---|---|
| Inbound delivery (`/hooks/jira-integrations/{id}`) | the integration in the URL, whose secret signed it |
| Push or comment on an existing link (task issue, finding status, retest comment) | the link's own `integration_id` |
| Create (finding ticket, task issue) and link an existing issue | `integration_id` in the request body, else the tenant's default |

The tenant's **default** integration is the newest connected Jira integration
whose client builds (`IntegrationClientResolver.Resolve`). A named integration
is loaded with `GetByTenantAndID`: another tenant's integration, a missing one
or another provider is `ErrNoTicketingIntegration`, never a fallback to a
different integration.

```
SyncService.clientFor(tenantID, integrationID)
   ├─ static client set?  (tests) ──► use it (only for its own integration)
   ├─ integrationID zero ──► ClientResolver.Resolve(tenantID)        (default)
   └─ else ──────────────► ClientResolver.ResolveByID(tenantID, id)  (connected only)
            │
            ▼
   IntegrationClientResolver  (internal/infra/jira/resolver.go)
     1. load the integration (by id in the tenant, or the default)
     2. decrypt credentials (AES-256-GCM / APP_ENCRYPTION_KEY)
     3. build *infra/jira.Client → adapt to app/jira.Client
```

The same resolver implements `MappingResolver` (`ResolveMapping` for the
default, `ResolveMappingByID` for a named integration in any status, with its
site URL in `MappingConfig.SiteURL`).

No connected, usable integration → `ErrNoTicketingIntegration` (wraps
`ErrValidation` → HTTP 400, not 500). Misconfigured integrations are skipped
(logged), not fatal.

### How an integration becomes connected

The resolver only uses integrations in status `connected`. A new integration
starts as `pending`; the create call then runs a connection test
(`IntegrationService.TestIntegration` → `IntegrationClientResolver.TestTicketingConnection`,
a `GET /rest/api/2/serverInfo` with the integration's own credentials) and
records `connected`, or `error` with the reason. The same test runs on
**Test connection** / **Sync now** (`POST /integrations/{id}/test`, `/sync`).
Before this existed nothing moved a Jira integration out of `pending`, so a
connection made from the UI was stored and then skipped by every ticket
operation.

### Supported providers

Only **Jira** has a ticketing client. `linear` and `asana` are declared in
`pkg/domain/integration` but have no client, so creating one is refused with
HTTP 400 (`ErrProviderNotSupported`) instead of being stored as an integration
that never runs. The rule is general — `Provider.HasClient()` gates every
category (any provider declared without a client is refused the same way),
and the integration response carries `supported: false` for any older row of
such a provider so the UI can show it honestly. GitHub Issues ticketing rides
the GitHub **SCM** integration (see `github-issue-ticketing.md`).

### Credential format

Jira Cloud REST uses basic auth = **account email + API token**. The connect
dialog stores both, packed as JSON in the encrypted `credentials` field:

```json
{ "email": "sec@acme.com", "api_token": "<token>" }
```

The resolver also accepts (in priority order): JSON `{email, api_token}`; a bare
token with the email from `config`/`metadata["email"]`; or a legacy packed
`"email:token"`. The integration's `base_url` is the Jira site
(`https://acme.atlassian.net`), validated against SSRF (`pkg/httpsec`).

## Setup (operator)

1. In Jira, create an API token (Atlassian account → Security).
2. In OpenCTEM: Settings → Integrations → Ticketing → Connect, provider **Jira**.
   Enter base URL, the Atlassian account email, and the API token. Pick the
   **default destination project** from the picker — `GET /api/v1/integrations/{id}/jira/projects`
   lists the projects visible to the credentials (stored as `config.ticketing.project_key`).
3. Create a ticket from any finding via the finding actions, or the
   `create-ticket` endpoint with `{"project_key": "SEC", "issue_type": "Bug"}`.
   When the request omits `project_key`, the tenant's default project is used.
4. (Inbound) On the integration, open **Inbound webhook**, copy the URL and
   generate (or enter) the secret, then create the Jira webhook with both
   (fail-closed without a valid signature).
   Without a webhook, turn on **Changes from Jira** on the connection: OpenCTEM
   then asks Jira every 2 minutes. Nothing has to be published.
5. (Outbound) **Changes to Jira** on the connection → **Finding moves, ticket follows**;
   for a custom Jira workflow, map your status names or publish a field mapping.

## Outbound status sync (RFC-006 Phase 3)

When a finding's status changes **in OpenCTEM**, the linked Jira issue is moved to
match — the reverse of the inbound webhook. **Opt-in** per integration and
reliable (off the request path):

```
VulnerabilityService.UpdateFindingStatus / BulkUpdateFindingsStatus
        │                                    (status actually changed AND finding has a ticket link)
        ▼  same transaction as the status write
durable_jobs row  kind = jira_status_sync (and github_status_sync)
        ▼  durable-jobs controller (FOR UPDATE SKIP LOCKED, 30 s doubling to 1 h, 8 attempts)
SyncService.SyncFindingStatus(tenantID, findingID)
   ├─ MappingResolver.ResolveMapping(tenantID)   → per-tenant status maps + the connection's switches
   │      (no Jira integration → no-op)
   └─ SyncFindingStatusToTicket(…, mapping)
        ├─ mapping.SyncEnabled == false           → no-op (opt-in gate)
        ├─ finding closed or claimed fixed, another finding still needs the issue
        │                                         → no move, one comment (sharedTicket)
        ├─ status_outbound[findingStatus] unset   → no-op (don't move the card)
        ├─ GetIssueStatus == target               → skip (echo-guard / idempotent)
        ├─ TransitionToStatus(issueKey, target)   → move the Jira card
        └─ no workflow transition to target       → AddComment (never hard-fail)
```

**A shared issue closes with its last finding** ([spec](../specs/shared-ticket.md)).
`sharedTicket` (`internal/app/jira/shared_ticket.go`) reads every finding on the issue: by its
address, by link record, and the open members of the task it belongs to. While one still asks for
work, the end of another moves nothing. The comment left instead does not name or count the
others. When the last one ends, the issue shows a claimed fix first, then a fix, then the last
verdict. A read that fails moves nothing and the job tries again.

**Echo-safe by construction:** the inbound webhook applies its change through
the finding service (`VulnerabilityService.ApplyTicketStatus`) with the context
marked `vulnerability.WithTicketInbound`, and `ticketSyncCtx`
(`internal/app/finding/status_effects.go`) queues no push for a move made under
that mark, so a Jira-driven change never re-triggers an outbound push. A
`GetIssueStatus`-equals-target check is the secondary guard.

An outbound push does come back, by webhook or by reading. It is recognised as
our own move and recorded in the timeline only
([Our own moves](#our-own-moves)). If it is ever not recognised, applying it is
harmless: the finding is already in the state the push came from, or it is
closed and `ApplyTicketStatus` refuses it with one comment on the issue.

**Why a durable job, not the notification outbox:** the notification outbox fans
events out to Slack/email by subscription; performing a Jira *transition* is an
action, so it is a durable job (`durable_jobs`, see
[durable jobs](durable-jobs.md)) written in the status write's transaction and run
with retry/backoff. A status change can no longer lose its push to a Redis outage,
and a Jira failure never fails the originating status change.

### The data flow of a code finding

A ticket of a finding with a data flow has a "Data flow" section right after
the location ([spec](../specs/ticket-data-flow.md)): one line per step with its
number, role (source, passes through, cleaned, sink), file, line and message.

- `ticketing.DataFlows` reads the flow and `ticketing.NewDataFlowSection` lays
  it out, for every writer: `ticketDescription` (Jira without a mapping),
  `buildIssueBody` (GitHub, in a closed code block) and the mapping attribute
  `finding.data_flow`. `finding.data_flow_code` (code of the same steps) has the
  Full data level and is in no preset.
- Limits: 8 steps (first, last, cleaning steps, then by the scanner's
  importance), 200 characters a message, 3,000 characters in all. What is left
  out is counted in the last line, with the link to the finding, which is
  never cut.
- Steps are scanner text: paths go through `DisplayPath`, everything through
  secret removal and the encoder of the ticket system. A secret or data
  exposure finding has neither value.
- The template filter `prefix:"text"` writes its text only before a value, so
  the preset leaves no empty line for a finding without a flow.
- Ingest stores the flow of a new finding before it announces the finding, so
  a ticket opened by a rule has the section. A flow that cannot be read leaves
  the section out; the ticket is still created.

## Outbound gate

Every path that sends finding or task content to a tracker asks one gate first,
`ticketing.EgressGate` (`internal/app/ticketing/egress.go`), for Jira and GitHub
alike:

| Route | Callers | Pentest findings |
|---|---|---|
| finding (generic) | `POST /findings/{id}/create-ticket` (Jira and GitHub) | refused |
| automation | workflow `create_ticket` and `update_ticket` actions | refused |
| task | `POST /remediation/tasks/{task_id}/ticket-links` (every member of the task counts) | refused |
| campaign | `POST /pentest/campaigns/{id}/jira/tickets` (campaign lead only) | allowed within the TLP limit |
| status sync | finding status pushes (Jira, GitHub), comments on a linked issue, task issue moves | allowed within the TLP limit |

- A finding is pentest content when its source is `pentest` or it names a
  campaign. Its campaign must be readable in the same tenant; otherwise it is
  refused (`pentest_without_campaign`).
- TLP: a campaign at TLP:RED is never sent (`tlp_red`), whatever the limit. A
  campaign above the organization's tracker limit is refused
  (`tlp_above_tracker_limit`). The limit is the pentest setting
  `ticket_max_tlp` (`PATCH /api/v1/tenants/{tenant}/settings/pentest`, owner
  or admin with `settings:write`, audited): `clear`, `green`, `amber`
  (default) or `amber_strict`; `red` is refused. Raising the limit (or
  turning off authorization before testing) needs step-up re-authentication,
  is audited high and tells every owner and administrator. A stored value the gate
  cannot read fails closed (`clear`), and a read error refuses the request.
- A refused create answers 403 with code `TICKET_EGRESS_REFUSED` and
  `details.reason` (`pentest_campaign_route_only`, `pentest_without_campaign`,
  `tlp_red`, `tlp_above_tracker_limit`). A refused background push is skipped
  and logged (a task issue records "not sent: refused by the outbound gate" as
  its sync error); a read error is retried.
- A task is checked against all of its findings (`ticketing.LoadFindings`).
  When one cannot be loaded, for example because it was deleted meanwhile,
  nothing is sent. A person gets 409 `TICKET_FINDINGS_CHANGED` and can try
  again; a status push stays due, and the next pass lists the findings again.
- Content (`ticketing.FindingContent`), applied by the Jira description, the
  GitHub body and mapping profile values:
  - secret findings: title (redacted) and location only. No preview (masked
    value), snippet, fingerprint, commit context or description;
  - findings whose data exposure risk is above `none`: severity, status and
    location only. The title becomes "Data exposure finding"; no description
    or fix guidance (they may quote the exposed records);
  - every other finding: title, description and fix guidance, redacted and
    encoded as below;
  - the location has one rule (`ticketing.OutboundLocation`) in the
    description, the mapped fields `finding.file_path` and `finding.location`,
    the findings table of a task and the GitHub body. A secret or a data
    exposure finding sends the place only: no query, fragment, path parameters
    or user part, e-mail addresses masked. Any other finding sends the path as
    the console shows it;
  - the name of the asset (`finding.asset_name`, the target in the title)
    follows the rule of the location. A data exposure finding sends no tags;
    a secret one, and the tags of the asset, have e-mail addresses masked;
  - in the path of a data exposure finding's location, a segment that holds an
    e-mail address or a phone, identity or card number is masked
    (`/users/***/orders`); the rest stays, so the place can be found;
  - a remediation task's title, fix and description
    (`ticketing.OutboundTaskText`) follow the findings of the task, all of
    them and not only those the person sees. With a secret or a data exposure
    finding among them, secrets, e-mail addresses and phone, identity and card
    numbers are masked, and a title that is a copy of a data exposure
    finding's title becomes "Data exposure finding". The comments on a task
    move follow the same rule. Any other task is sent as it is written;
  - the numbers come from one set of patterns (`safetext.MaskPersonal`). It
    cannot recognise names, postal addresses, dates of birth, user names,
    numbers of fewer than 9 digits, identity numbers with letters, or a phone
    number in groups without "+" or 0 in front. Other numbers of 9 digits or
    more are masked too;
  - the rule applies when a ticket or a comment is written. Existing tickets
    are not changed: the platform never rewrites the text of a ticket, and it
    finds an existing ticket by its marker, not by its text;
  - a check result comment (a fix confirmed or refused, a finding seen again)
    uses the title of the ticket, and carries the reason only for a finding
    whose full content may leave. Every comment is redacted as a whole.
- Data scope comes first: by-id routes are behind the data scope guard
  (out-of-scope and other-tenant findings answer 404), and task issues need
  every member in the caller's scope (`TaskForChange`).

## Safety properties (shipped)

- **Idempotent create** (#134): a finding already ticketed in the target project
  (its `WorkItemURIs` contains `/browse/<PROJECT>-`) is not re-created.
- **Duplicate-proof create** (research 220 P0-8): every finding or task issue
  the platform creates carries a marker in the create request itself: the
  issue entity property `openctem` = `{"o": <object id>, "k": "task"|"finding",
  "i": <integration id>}` and, where the request already sends labels, the label
  `openctem-ref-<object id>`. Before creating, the platform searches the label
  on the integration (`labels = "openctem-ref-<id>" OR text ~ "\"openctem-ref-<id>\""`, with the property returned)
  and adopts an issue only when its **property** names exactly this object,
  kind and integration, and the issue is in a configured project (the target
  project, or, when the caller named none, any project still used for tickets,
  so a change of the default project does not open a second ticket for a
  finding that has one; a project named by the caller counts alone). An issue
  in the target project is taken first, otherwise the oldest of the others. A create whose response was lost (Jira created
  the issue, the call timed out) or whose link was not recorded is recovered by
  the next attempt instead of opening a second issue. A copied label, or a
  marker of another object, kind, integration or tenant, is never adopted; if
  the lookup fails the create is refused rather than risk a duplicate. The
  label is the search key because issue properties are only searchable in JQL
  when an installed app indexes them. A mapping profile that sends no labels
  gets no label (a create screen without labels would refuse the issue); its
  description, when it sends one, ends with the line
  `OpenCTEM reference: openctem-ref-<id>`, which the text half of the search
  finds. The Check warns on both weaker cases: `dedup_by_text` (description
  only) and `dedup_none` (neither labels nor a description: a lost create
  answer can open a second issue).
- **Issue search address.** Jira Cloud removed `/rest/api/2/search` (it
  answers 410); the platform uses `/rest/api/2/search/jql`, which refuses a
  query that is only an `ORDER BY` (every query here carries a restriction:
  the label for the marker look-up, the used projects for the picker), pages
  by `nextPageToken`, and returns only ids unless `fields` and `properties`
  are asked for. Jira Data Center only has the classic address. A client
  learns which one a site serves from its answers, not from its host name: the
  new address first, a 404 or 405 means the classic one, and a 410 from the
  classic one switches back; the result is kept per client.
- **The new search is not immediately consistent**: an issue created a second
  ago may not be found yet. A retry stays safe in three layers: the stored
  ticket link (an issue already linked is never created again), the marker
  look-up before every create, and, when a create ends without a clear answer
  (lost answer, time-out, 5xx), the client itself looks for the issue by its
  marker after 2, 4 and 8 seconds and returns it as the created issue when it
  is found. When it is still not found, the create fails with its own error and
  the next attempt (a later job run or a new press of the button) looks up the
  marker again before it creates anything; a lookup that fails refuses the
  create. A window remains only when the search stays behind for longer than
  that.
- **The tracker's refusal is not the person's mistake.** When Jira refuses or
  does not answer a look-up, a create or a search made for a person, the
  error is a `TrackerRefusedError`: a plain sentence with what to do, HTTP 502
  from the create-ticket and picker routes (never a 500, never a 400), stored
  as `tracker_error` by the create policy. It is not a validation error, so
  nothing that treats `ErrValidation` as the person's input sees it; the
  cause (upstream status, `RetryAfterError` with its Retry-After) stays in
  the chain for the job runner. A create whose request certainly never left
  (name lookup, refused connection, certificate, the outbound guard's refusal)
  is not looked up by marker; the look-up stops at its first failure and stays
  inside the request's deadline.
- **The issue picker** (campaign ticket links) searches only the projects the
  organization uses for tickets (the default project, routing rules and mapping
  profiles), the same set an issue can be linked from, and drops any other
  issue the site returns. An exact key of another project answers like a key
  that does not exist.
- **Secret redaction** (#135): secret-leak findings never copy the raw value, the
  masked preview, the snippet or the fingerprint into a ticket (outbound gate);
  descriptions are run through redaction patterns as defense-in-depth.
- **Output encoding** (RFC-040 §5.4): finding text is attacker-influenced (a
  scanned page title, a file path, a sensor report) and the description is Jira
  wiki markup (REST API v2). Every value is secret-redacted first, then encoded
  by `pkg/safetext`. One-line values (title, location) are
  backslash-escaped (`JiraWikiInline`), and the scanner description goes into
  a `{noformat}` block it cannot close (`JiraWikiBlock`). URLs are defanged
  (`https[:]//…`), and control, bidi and zero-width characters are removed
  (Trojan Source). Lengths are capped. The summary is plain text: one line,
  cleaned, at most 240 characters. Scanner text therefore cannot add links,
  `[~user]` mentions, `!image!` tracking pixels or `{html}` macros to a ticket.
  The Mobilization brief is operator-written guidance: it keeps its formatting
  and is only cleaned.
- **Outbound opt-in**: every switch defaults to off, so connecting an integration never
  silently writes to existing Jira issues.

### Whether a connection works

`GET /api/v1/integrations/ticketing-status` (all connections, one query) and
`GET /api/v1/integrations/{id}/ticketing-status` word what is already stored; they ask no
tracker ([spec](../specs/ticketing-connection-page.md)). The login is proven by the newest of
a good connection test, a ticket the platform created and an answer to reading changes, for
24 hours. A login refused while reading counts against it, whatever the last test said. Lines
behind a login that does not work say so instead of showing an old result. The answer holds
codes and times, never an account, a credential or the tracker's own error text.

In the console, `/settings/integrations/ticketing/{id}` shows these lines, each with at most one
button, its fix, and the projects tickets go to. **Check now** runs the connection test. A login that
is not proven any more is tested once when a person who may manage opens the page.

### What is written to existing tickets

Stored per connection in `ticketing_sync_settings` ([spec](../specs/ticket-sync-switches.md)),
read and changed with `GET`/`PUT /api/v1/integrations/{id}/ticket-sync`. No row means off.

| Switch | Off | On |
|---|---|---|
| `ticket_follows_finding` | no move of a finding's ticket and no comment about one | the published field mapping of the project and issue type decides |
| `ticket_follows_unmapped` | tickets of projects without a published finding mapping stay | they move by `status_outbound`; counts only with the switch above |
| `check_result_comments` | no comment about a retest or scan result | they are posted; the note on a finding closed because its asset left the scope, and the note that a shared issue stays open, need both |

A request that names only `ticket_follows_finding` and changes it takes
`ticket_follows_unmapped` with it. Switches that cannot be read stop the write and the job
retries. Issues of remediation tasks and campaign epics do not depend on them.

The migration `ticketing_sync_outbound_switches` stored what each connection did before: a
published finding mapping moved its tickets whatever `ticketing.sync_enabled` said, and
other projects and all comments followed `sync_enabled`. That key is no longer read; a
request that would change it is refused with 400. `comments_out` in a field mapping never
had an effect: imported files may carry it, and it is ignored.

## Mappings (configurable per integration)

`MappingConfig` (`internal/app/jira/mapping.go`) holds the maps. `DefaultMappingConfig()`
is the stock-Jira default; `ParseMappingConfig(integration.Config())` overlays a
tenant's `config.ticketing` overrides (partial configs only change what they
specify; invalid targets skipped). Defaults:

| Direction | Default mapping |
|-----------|-----------------|
| severity → Jira priority | critical→Highest, high→High, medium→Medium, low→Low, info/none→Lowest; anything else `default_priority` (Medium) |
| Jira status → finding (inbound) | done/resolved/closed/completed/fixed/verified→fix_applied; in progress/in review/in development/reviewing→in_progress; open/to do/backlog/selected/reopened→confirmed. `duplicate` is not mapped (marking a duplicate is a triage decision). Only `confirmed`, `in_progress` and `fix_applied` may be inbound targets, in the defaults or an overlay |
| finding → Jira status (outbound) | new/confirmed→To Do; in_progress→In Progress; fix_applied/resolved→Done (false_positive, accepted, duplicate unset by default) |

Customers with custom workflows (`In Dev / QA / Shipped / Won't Do`) set their
own names via `config.ticketing`.

### `config.ticketing` reference

```json
{ "ticketing": {
    "project_key": "SEC",
    "issue_types": {
      "finding": { "id": "10042", "name": "Security Finding" },
      "task":    { "id": "10043", "name": "Remediation Task" },
      "epic":    { "id": "10000", "name": "Epic" }
    },
    "default_priority": "P3",
    "severity_to_priority": { "critical": "P1", "high": "P2" },
    "status_inbound":  { "Shipped": "fix_applied", "QA": "in_progress" },
    "status_outbound": { "resolved": "Done", "false_positive": "Won't Do", "in_progress": "In Dev" },
    "routing": [
      { "match": { "scope": ["external"], "severity": ["critical","high"] }, "project_key": "EXT", "issue_type": "Security Bug" },
      { "match": { "tag": ["pci"] }, "project_key": "PCI" }
    ]
}}
```

| Key | Direction | Meaning |
|-----|-----------|---------|
| `project_key` | create | **Default destination project** when the request omits one and no routing rule matches. Empty = the request must pass `project_key`. |
| `routing` | create | Ordered rules selecting the destination project (+ optional `issue_type`) by finding/asset attributes — **first match wins**, falls through to `project_key`. See below. |
| `status_outbound` | outbound | finding status → Jira status NAME. Unset finding status = no push; unreachable target = comment. Defaults cover stock Jira (To Do/In Progress/Done). |
| `status_inbound` | inbound | Jira status name → finding status (overlays defaults; case-insensitive). |
| `severity_to_priority` | create | finding severity → Jira priority. A new ticket without a field mapping sends the finding's priority class instead (P0 Highest, P1 High, P2 Medium, P3 Low) while this table and `default_priority` are the defaults; an organization that edited either keeps its values, and a finding without a class uses this table. Written when the ticket is created. |
| `issue_types` | create | The issue type of each kind of issue (`finding`, `task`, `epic`), by id and name. See "Issue types" below. |
| `default_priority` | create | priority when a severity has no mapping. |

> **Create now applies the per-tenant mapping.** `CreateTicketFromFinding`
> resolves `config.ticketing` and uses it for the destination project
> (`project_key`), issue type (`issue_types.finding`), and severity→priority. With no config the defaults reproduce
> the original behavior exactly. **Destination resolution order:** explicit
> request `project_key` → first matching **routing** rule → tenant default
> `project_key` → else a validation error (we never guess where a ticket goes).

#### Routing rules

> Once an organization saves its [ticket route table](ticket-routing.md)
> (one ordered table across every Jira integration, with site, project and
> issue type per route), that table decides the destination and the
> per-integration `routing` below is no longer read for creates. Until then
> it applies unchanged, and the route editor offers these rules as the
> starting table.

`routing` is how "each Jira project = a team / business unit" is expressed
**without making a project an asset**. Each rule has a `match` block and a
target `project_key` (+ optional `issue_type`):

- **Conditions** — `severity`, `tag` (finding-level); `scope`, `criticality`,
  `asset_group` (asset-level). Each accepts a string or array; values are
  case-insensitive. Within a condition values are **OR**'d; across conditions
  they are **AND**'d; an omitted condition is a wildcard.
- **Order matters** — the first matching rule wins; put the most specific rules
  first. A rule with no `project_key` is dropped (it could never route).
- **Asset attributes** (`scope`/`criticality`/`asset_group`) come from the
  finding's asset via `AssetRouteResolver`
  (`internal/infra/jira/asset_route_resolver.go`). An `asset_group` value
  matches a group the asset belongs to by its **id** or its **name**
  (case-insensitive), read from the tenant's own asset groups
  (`AssetRouteGroupReader`). A failed asset or group read matches on the
  finding's own fields only (logged).

### Issue types

An organization files each kind of issue as its own Jira issue type, custom
types included: findings as "Security Finding", remediation tasks as
"Remediation Task", campaigns as "Initiative".

- **Choice.** Settings → Integrations → Ticketing → Configure → Issue types:
  one row per kind, a select over the issue types of the default project
  (`GET /api/v1/integrations/{id}/jira/issue-types`, sub-task types hidden),
  a suggestion by name, the mapping state of the chosen type and the last
  create refusal. Stored as `config.ticketing.issue_types.<kind> = {id, name}`.
- **Id and name.** The id is sent for an issue in the default project (a
  rename in Jira changes nothing). Any other project (a routing rule, or an
  explicit project) gets the **name**: a team-managed project has its own ids.
  A routing rule's `issue_type` still overrides the finding type for its route.
  Nothing chosen: `Bug` (finding), `Task` (task), `Epic` (epic).
- **Fields and statuses.** The required and custom fields of a type and its
  workflow are mapped by a published ticket field mapping (RFC-097) of that
  kind, project and type. Creates pick the profile by **(kind, project, issue
  type)**: findings with the finding profile, remediation tasks with the task
  profile (its fields on create, its workflow path for every task state move;
  a state without a target posts the progress comment). Campaign epics use the
  built-in fields.
- **Check on save.** When the default project or the issue types change, the
  update (and a create that sets them) asks Jira with the integration's own
  credentials (`IntegrationClientResolver.CheckTicketingIssueTypes`): the type
  exists in the default project, is not a sub-task type, and every required
  field without a default is filled by the built-in create (`summary`,
  `description`, `issuetype`, `project`, `reporter`, `priority`, `labels`) or
  by a published profile of that kind and type (epics: built-in only). Jira not
  answering refuses the save (the choice cannot be verified). The refusal
  names the type and the fields and says what to do.
- **Inbound.** A status change picks the profile of the issue's **own issue
  type** (`issue.fields.issuetype.id` of the delivery) and kind: a remediation
  task's own issue uses the task profile, else the finding profile of the same
  type (same workflow), else the built-in name map. A profile of another type
  is never applied, so one type's "Won't Do" can never be read with another
  type's workflow.
- **Outbound status.** The profile is picked by the issue's current type, read
  from Jira (`GET /rest/api/2/issue/{key}?fields=issuetype`), so a type changed
  in Jira follows the new type's mapping.
- **Health.** A create Jira refuses with field errors (`400` with
  `errors{field: message}`) keeps the field **ids** only (well-formed, at most
  20; Jira's messages are dropped). With a profile, the profile is marked
  drifted (the mapping list shows "Jira changed"); without one,
  `integrations.metadata.ticketing_health.<kind> = {issue_type, fields, at}` is
  written with a single-key `jsonb_set` (no race with config saves) and shown
  under that kind on the Configure dialog. The next successful create of the
  kind, or a passing save check, clears it. The caller gets a validation error
  naming the fields.
- **Migration** `ticketing_issue_types` moved the single `issue_type` name of
  before into `issue_types.finding` and `.task` and removed the key.

### Changes from Jira

One switch per connection, "Changes from Jira"
(`ticketing_sync_settings.finding_follows_ticket`, no row means off;
`GET`/`PUT /api/v1/integrations/{id}/ticket-sync`, `integrations:manage`, saving
needs a recent sign-in, audited). On means that changes arrive, with or without
a webhook. Specification:
[changes from Jira without a webhook](../specs/jira-changes-without-webhook.md).

- **Reading.** `JiraChangeReadController` runs on every API replica. Every 10
  seconds it leases connections that are due (`JiraChangeRepository.ClaimDue`:
  switch on, not disabled, at least one linked ticket or campaign epic; `FOR
  UPDATE SKIP LOCKED` and a three-minute lease). At most 8 rounds run at the same
  time per replica, beside the tick, so a slow site delays nobody.
- **How often.** Every 2 minutes. While a signed message was received within a
  day: every 15 minutes, as a safety net. A new or removed secret, or a day
  without a message, brings back 2 minutes. This is not a setting. Each connection
  has its own fixed moment within the interval, so many connections never ask at the
  same second, also after a restart.
- **One round** (`SyncService.ReadChanges`): who are we (`/myself`; a refused login
  must not look like an empty list), what time is it there (`/serverInfo`), which
  tickets changed (search: id, key and update time only, in the projects used for
  tickets). Only tickets this connection links are read further: their fields
  (`/issue/bulkfetch`) and their status, resolution and assignee history
  (`/changelog/bulkfetch`), 100 at a time. Data Center has no bulk addresses and
  is read ticket by ticket. Public comments are read when the mapping imports
  them.
- **Place.** `jira_change_reads.read_from` keeps the place per project on Jira's
  clock. It moves only when everything before it is stored, and stays 15 minutes
  behind because the search can lag. The query uses relative minutes: a date would
  be read in the time zone of the Jira account. A project Jira refuses keeps its
  own place while the others go on.
- **One path.** An entry becomes the message the webhook would have sent, with the
  ticket's fields as they were at that moment, and goes through `applyChange` like
  every webhook message. There is no second set of rules.
- **Once, in order.** A ticket is locked while its changes are handled
  (`LockIssue`). `jira_change_entries` keeps the handled entry ids for 30 days.
  An entry older than a handled one is recorded in the timeline, not applied; its
  assignee is still stored. If the process stops between applying and storing, the
  entry is applied again, which finds the finding already there.
- **What is not taken over.** Changes made before the switch was turned on, and
  before a person linked the ticket. An outage longer than 29 days loses the
  changes older than that.
- **Failures.** 429 waits at least as long as Jira says (up to 24 hours), and
  saving the connection does not shorten it. Everything else backs off from 2
  minutes to an hour. A failing connection that was changed (a new token) is asked
  again after 2 minutes. No write to a healthy connection starts a round early,
  whoever writes. The place stays.
- **What the connection shows** (`changes_from_jira`, `DescribeChanges`): off,
  paused, waiting (no linked ticket), starting, on, or a problem with a sentence.
  Three missed rounds are a problem too. With the switch off, a signed message
  gets 200, changes nothing, and its time is shown
  (`last_ignored_message_at`). Saving or replacing a webhook secret turns the
  switch on.
- **Load.** A quiet round is 3 requests, however many tickets are linked: 90 an
  hour per connection, 12 while a webhook works. 100 connections with 1,000 linked
  tickets each: 9,000 an hour together. Changed tickets add at most one request per
  100 found and two per 100 linked ones per round, and stay in view for about 15
  minutes.

#### Our own moves

Before OpenCTEM moves a ticket it stores the move in `jira_own_moves` (ticket,
status before and after); a path of several steps stores each step. The answer
confirms the record, a clear refusal removes it, a lost answer leaves it open.
A history entry is ours when the connection's account made it and it fits a
stored move that is not used yet, oldest first. An open record can be used for one
hour, a confirmed one for a day. Everything else by that account is a person's
move and counts, so a connection made with a person's own token works. A person's
move that ours replaced before it was read is recorded only: the finding has
decided since. The finding's history shows it with the person, the time in Jira and
the later move (`not_applied`, `later_*` on the entry); our own moves are shown as
OpenCTEM's (`own_move`). Use a separate Jira account anyway: the ticket's history is easier
to read.

### How an inbound status change is applied

An inbound change goes through the finding service, never a direct row write
(`VulnerabilityService.ApplyTicketStatus`, wired as the sync service's
`InboundStatusApplier`):

- **Only the delivering integration.** The delivery names its integration;
  the mapping, the allowed projects, the published profile, the campaign epic
  and the refusal comment all come from that integration. A tenant with two
  Jira sites that both have an issue `SEC-1` moves only the links of the site
  that sent the change.
- **Every linked finding.** The findings linked to the issue in `ticket_links`
  of that integration, matched by the issue's id (`issue.id`, stable when the
  issue moves to another project and its key changes) and then by its key for
  links that recorded no id or the same id (a key now worn by another issue
  matches nothing); the findings whose `work_item_uris` contain the issue's
  browse URL built from the integration's own site (never from the payload's
  `self`; partial GIN index `idx_findings_work_item_uris`); and the open
  members of the tasks whose issue it is. At most 500, not one arbitrary
  finding.
- **Same path for GitHub.** `GitHubTicketService.HandleIssueEvent` calls the
  same applier with integration `github` (fix claim, risk-acceptance request,
  in progress) and the same proof-of-fix hook.
- **Same rules as a person's bulk change**, with the Jira integration as the
  recorded actor (`StatusTransition{Source: "jira", ActorType: "integration"}`,
  so each step's timeline entry commits with it): the transition map, the
  pentest and approval gates, tenant scope.
- **Done = fix claimed.** A target of `fix_applied` is a "mark fixed": legal
  steps (`new → confirmed → in_progress → fix_applied`), the ticket named in the
  note, a proof-of-fix re-check queued per finding (plus the verification-scan
  hook). A finding already `fix_applied` is left alone. Nothing is ever closed:
  a retest, a covered scan or a reviewer verifies.
- **In Progress / reopen** walk the legal open steps (`new → confirmed →
  in_progress`, `fix_applied → in_progress`).
- **Refusals are commented back** on the issue: one comment listing each finding
  the rules kept where it is (a closed finding, a pentest finding, ...) with the
  reason, not repeated for the same issue, status and reasons within an hour.
- **A campaign's epic**: a done status marks the campaign's findings fixed
  through the campaign resolve only when the epic was closed as fixed: its
  resolution (else, with no resolution, its status name) clearly means fixed
  (`ticketmap.DoneMeaning`). An epic closed as Won't Do, Canceled, Declined,
  Duplicate or a bare "Closed" claims nothing: OpenCTEM posts a note on the
  epic and the event is audited either way (`remediation_campaign.epic_done`,
  with the issue, status id, resolution, Jira account and outcome). It never
  completes the campaign. The epic is matched by its key at its browse URL on
  the delivering integration's site.

> Inbound never auto-applies `false_positive`/`accepted` (they require approval),
> and a Jira status that means fixed maps to `fix_applied` (not `resolved`, which
> needs verification); the rescan hook promotes to `resolved`. A done status is
> not always a fix: a mapping profile maps each done status by its id
> (`AutoMapStatus` reads the name: fixed-like names claim a fix, False Positive
> and Risk Accepted open their requests, a duplicate close is a suggestion for
> a person, an unclear name such as "Closed" gets no rule). A move to a done
> status the profile does not name changes nothing and leaves one note on the
> issue, recorded in the audit log as `ticket.status_no_rule` (integration, issue, status id, outcome); the Check warns on it (`done_status_unmapped`), on a saved rule that
> counts every done status as a fix (`done_counts_as_fix`, kept as saved until
> the admin changes it), and on a close that leaves the resolution empty
> (`resolution_unset`, `resolution_never_set`).
> Without a mapping profile the built-in name map applies: Done, Resolved,
> Closed, Completed, Fixed and Verified are fix claims (`fix_applied`, a
> verification queued; never `resolved`). The inbound webhook dialog says so
> when the connection has no published finding mapping. See
> [RFC-006 Phase 3 §3.6.1](../rfcs/RFC-006-phase-3-bidirectional-sync.md) for the
> full status-model rationale.

### External assignee (tracker side of a link)

Every inbound delivery of a Jira integration, with or without a status
change, records on the issue's active links of **that integration** (matched
by the issue's id, or by key for links that recorded no id):

- `external_assignee_id` / `external_assignee_name`: the Jira account the
  issue is assigned to (from the changelog's `assignee` item: `to` and the
  display name; an unassign clears both), and
- `external_status_category` (`todo`, `in_progress`, `done`, from
  `fields.status.statusCategory.key`) and `external_updated_at` (the payload
  timestamp; an older delivery never overwrites a newer one).

The display name is untrusted text: HTML tags and angle brackets, control,
bidi and zero-width characters are removed, whitespace folded, length capped
at 255 (`ticketlink.SanitizeExternalName`), and it is still escaped wherever it
is rendered. The account is a **label only**: it is never written as a
platform assignee, never counted as a member and grants no data access; the
task or finding owner stays accountable. The API returns it on every ticket
link (`GET /findings/{id}/ticket-links`, `GET /remediation/tasks/{task_id}/ticket-links`)
as `external_assignee {account_id, display_name}`, `external_status_category`
and `external_updated_at`.

Personal data: only the account id and display name are stored. Unlinking a
link (or the issue being deleted) clears them; deleting the organization
deletes its links. A tracker account is not a member, so member erasure has
nothing to remove; erasure on a tracker-side signal comes with OAuth.

## Tracker history on the finding timeline

Comments and status changes of a linked Jira issue are copied into the
timeline of every finding linked to the issue on the delivering integration
(`internal/app/jira/tracker_history.go`), so the history stays in OpenCTEM
when Jira is no longer used.

- **Comments** (`comment_created`, `comment_updated` deliveries) are copied
  only when the published mapping profile of the issue's project has
  "Import Jira comments to the timeline" on (`Spec.CommentsIn`), and only
  when the comment is public in Jira: a comment restricted to a role or a
  group (`visibility`) or an internal service-desk note (`jsdPublic: false`)
  is never copied, since finding viewers are not its audience. The text is
  masked before it is stored (`safetext.RedactSecrets`, then
  `safetext.MaskEmails`), capped at 10,000 characters, and stored as a
  `tracker_comment` entry with the author's display name, the issue key and
  the time Jira gives (names are e-mail-masked too). All later edits of a
  comment share one "edited" entry, replaced in place by a newer edit (an
  older, late delivery changes nothing). The web console shows it as a
  read-only comment card marked "From Jira" (no edit, delete or reactions).
  A deleted Jira comment stays in the timeline (history is kept).
- **Status changes** (an issue update with a status item in its changelog)
  are always recorded as `tracker_status_changed` (from, to, the Jira user's
  display name, the time). Moving the finding stays with the inbound status
  rules above; the entry itself changes nothing.
- **Once each.** `tracker_history_imports` keys every entry by tenant,
  finding, integration, kind and the tracker's own id (comment id, comment id
  plus `@edit`, changelog id) and keeps the edit time (`source_updated_at`). The key and the timeline entry are written in
  one transaction, so a redelivered webhook adds nothing.
- **Scope.** Only findings linked to the issue (finding links, active) on the
  delivering integration of the tenant the signed delivery belongs to receive
  the entry; the key's foreign key is on `(finding_id, tenant_id)`. Who can
  read an entry follows the finding's data scope like every timeline entry.
- The Jira webhook must send the comment events too: subscribe it to
  **Issue updated**, **Comment created** and **Comment updated**.

#### Our own comments

A comment OpenCTEM posts (a check result, a note with a move) is not copied back:
the timeline already has what it reports. Before a comment is sent, a hash of its
text is stored in `jira_own_comments`; Jira's answer adds the comment's id, and a
clear refusal removes the record (`internal/app/jira/own_comments.go`).

- A comment that comes in with a known id is ours. When somebody has changed its
  text in Jira, the changed text is copied as an edit, with the person who made it.
- Without an id (Jira's message came before its answer, the answer was lost, or the
  comment went out with a move, for which Jira names no id) it is ours when the text
  equals one that was sent to the same ticket and has no id yet, and the connection's
  account wrote it. A record is used once.
- A record with an id stays as long as the connection; one without is kept 30 days.
- Any other comment by the connection's account is a person's and is copied.
- Copies made before this existed stay stored. The timeline leaves out those that
  are word for word one of our check results (`notOurCheckComment`).

Planned: a final import of each linked issue's comments and status history
when a connection is disconnected.

### Deleted issues

An issue deleted in Jira never closes or changes a finding. It is found in two
ways (`internal/app/jira/issue_deleted.go`):

- the signed `jira:issue_deleted` webhook of the integration (subscribe to the
  "issue deleted" event next to "issue updated"). The issue's active links of
  that integration are matched by id, then key. When the integration can still
  read the issue, the event is ignored: a forged or misrouted event cannot
  unlink a live issue.
- the daily check (`TicketIssueCheckController`, hourly passes of at most 200
  tracker reads, each active link at most once a day; `drift_checked_at`,
  `idx_ticket_links_drift_check`). An issue the tracker no longer has, in a
  project the integration still lists, is deleted. An issue in a project the
  integration cannot list any more gets a sync error instead (access lost, not
  deleted). When more than half of one integration's checked links (and at
  least 5) look deleted in one pass, nothing changes and a warning is logged:
  that is lost access far more often than mass deletion.

Then each link moves to state `deleted` (the row stays as history, its external
assignee is cleared), the issue's URL leaves the finding's ticket list, the
finding's timeline gets an `unlinked` entry with reason `issue_deleted`, and
the finding's assignee (else the person who made the link) gets an in-app
notice. The finding keeps its status. The finding page shows "SEC-12 was
deleted in Jira" with "Create a new ticket": a new issue is made only when a
person asks.

## Leaving a tracker: delete refused, disconnect keeps history

Deleting a ticketing integration would delete its issue links with it (the
`ticket_links` foreign key cascades) and with them every issue key, URL, last
status and tracker assignee. So `DELETE /api/v1/integrations/{id}` answers
**409 `INTEGRATION_HAS_TICKET_LINKS`** while the integration owns any link, in
any state (an unlinked or deleted link is history too); `details.ticket_links`
holds the count. `IntegrationRepository.Delete` locks the integration row
(`FOR UPDATE`), counts the links and deletes in one transaction; a link being
written takes a key-share lock on that row through its foreign key, so it
waits and is counted, never removed by the cascade.
An integration with no links is deleted as before.

The way out is **"Disconnect and keep history"**:
`POST /api/v1/integrations/{id}/disconnect` (`integrations:manage` plus a
recent sign-in, ticketing integrations only, tenant-scoped: another
organization's id answers 404). It:

- sets the integration to `disabled` with status code
  `INTEGRATION_DISCONNECTED_KEEP_HISTORY`, so nothing syncs (outbound needs a
  connected integration; inbound deliveries to a disabled one are refused);
- removes the stored API token and the inbound webhook secret, so neither can
  be used again; saving a new token and enabling it brings it back;
- keeps every issue link, read-only, with its key, URL and last status, and
  keeps the mappings and routes;
- writes the audit entry `integration.disconnected` (high severity).

The settings page offers it in the row menu of a Jira connection, and opens it
when a delete is refused. The row then reads "Disconnected on <date>. Issue
links are kept as history."

Planned: a final import of each linked issue's comments and status history
before the disconnect, and the archived state on links.

## Roadmap (RFC-006)

| Phase | Scope | Status |
|-------|-------|--------|
| 0 | Per-tenant client resolver | **Done** (#137, openctemio/ui#152) |
| 1 | `MappingConfig` type + defaults (zero behaviour change) | **Done** (mapping.go) |
| 2 | Configurable mapping (`status_outbound`/`status_inbound`/`sync_enabled`) backend + UI editor | **Done** (#168 backend; UI in openctemio/ui#193) |
| 2b | Wire mapping into **create** (project/issue-type/priority) + default project + project picker | **Done** (#207, openctemio/ui#184) |
| 3 | Outbound status sync (durable job + echo-guard, opt-in) | **Done** (#167, #171) |
| 4a | Routing rules (severity/tag/asset scope/criticality/asset group → project_key) | **Done** (#209; UI in openctemio/ui#189; asset groups filled since RFC-159) |
| 4b | 2nd provider (GitHub Issues) + typed `ticket_links` table | **Done** (GitHub Issues: create, inbound, close/reopen push; ServiceNow not built) |

### UI surfaces (shipped)

The full operator UI is in the `ui` repo:

| Surface | Where | PR |
|---------|-------|-----|
| Connect Jira (base URL + email + token) | Settings → Integrations → Ticketing | openctemio/ui#152 |
| **Default project picker** (lists `GET /integrations/{id}/jira/projects`) + sync toggle | Configure dialog | openctemio/ui#184 |
| **Mapping editor** (issue type, default priority, severity→priority, outbound status names) | Configure dialog | openctemio/ui#193 |
| **Routing rules editor** (severity/scope/criticality/tag → project) | "Routing" dialog on the integration card | openctemio/ui#189 |
| **Create ticket from a finding** | findings table row menu + finding **detail drawer** | openctemio/ui#189 (row), openctemio/ui#192 (drawer) |

> The Configure dialog also edits the inbound status-name mapping
> (`config.ticketing.status_inbound`, Jira status → confirmed, in progress or
> fix applied).

Related future work (its own RFC): **Jira Assets / JSM CMDB** — pull asset
business-context to enrich prioritization, push discovered assets, link CI
objects to finding tickets. Today only the core issue API is used. A Jira
**project** is a routing destination (config), **not** an OpenCTEM asset; the
Jira *site* is the thing that can be modeled as a `web_application` asset.

## Key files

```
internal/app/jira/sync_service.go             SyncService: create, inbound webhook,
                                              SyncFindingStatus(ToTicket) (outbound), resolvers, redaction
internal/app/jira/mapping.go                   MappingConfig (severity/status maps, status_outbound) and the connection's switches
internal/infra/jira/client.go                 Jira REST client (CreateIssue/GetIssueStatus/
                                              GetTransitions/DoTransition/AddComment/TransitionToStatus/ListProjects)
internal/infra/jira/resolver.go               IntegrationClientResolver: ClientResolver + MappingResolver + adapter
internal/app/jira/changes.go                   one path for webhook messages and reading; our own moves
internal/app/jira/change_reader.go            one round of asking Jira for changes
internal/infra/controller/jira_change_reader.go   JiraChangeReadController: lease, workers
internal/infra/postgres/jira_change_repository.go   place, lease, handled entries, own moves
internal/infra/jira/asset_route_resolver.go   AssetRouteResolver: asset scope/criticality for routing rules
internal/infra/jobs/durable_jobs.go           durable-job handlers (status sync, invitation e-mail)
internal/infra/controller/durable_jobs.go     DurableJobsController: lease, timeout, backoff, bury
internal/app/finding/ticket_inbound.go        ApplyTicketStatus / RequestTicketDisposition (inbound rules)
internal/app/finding/status_effects.go        ticketSyncCtx: queues the pushes, skips ticket-inbound moves
internal/app/jira/create_policy.go            PolicyGate: create policy, holds, per-finding lock
internal/infra/http/handler/jira_webhook_handler.go   create-ticket + inbound webhook
internal/app/finding/vulnerability_service.go  status writes queue the outbound sync (EnableTicketStatusSync)
internal/server/{services,workers,main}.go         wiring (resolvers, worker handler, enqueue hook)
```
