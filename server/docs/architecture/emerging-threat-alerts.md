# Emerging-threat alerts

Design: [RFC-117](../rfcs/RFC-117-emerging-threat-alerts.md).

"Does this new vulnerability hit us?" answered per organization, with one
alert per vulnerability (never one message per asset) and a transparent
score that decides whether to interrupt someone.

## Pipeline

```
vulnerability bundle import (20 min) ─┐
KEV refresh (hourly, conditional)     ├─► vuln_events (global, public facts)
EPSS refresh (daily)                 ─┘          │ planner cursor (gap-safe)
                                                  ▼
matcher creates findings ──────────────► threat_alert_queue (tenant, vuln)
                                                  │ threat-alert-planner (1 min, exclusive)
                                                  ▼
                       threat_alerts + threat_alert_assets (per organization)
                                                  │ ETS, level, cap, quiet hours
              ┌───────────────────────────────────┼─────────────────────────┐
              ▼                                   ▼                         ▼
   immediate: outbox emerging_threat      daily digest 08:00 local     listed only
   + in-app (administrators)              outbox, in-app, e-mail       (the page)
```

## Flow

Verified against `develop` (2026-11-05); unchanged since v0.19.1.

### Planner pass (`threatalert.Planner.Run`, controller `threat-alert-planner`)

```mermaid
sequenceDiagram
  autonumber
  participant C as controller (1 min, exclusive, 2 min budget)
  participant P as threatalert.Planner
  participant ST as PlannerStore (postgres)
  participant N as outbox, in-app, mailer
  C->>P: Run(ctx, 2m)
  P->>ST: fanOut, PlannerCursor, EventsAfter(cursor, 500)
  P->>P: stop at an id gap younger than 15 min (older: skipped, counted, logged)
  P->>ST: TenantsAffectedBy(page vuln ids), one query per page
  P->>ST: Enqueue (tenant, vuln), ResolveVuln for rejected (rejected_upstream), SetPlannerCursor
  P->>ST: baselines, TenantsWithoutBaseline(10), ActiveWindowVulns(30 d events, 90 d KEV)
  P->>ST: ReconcileDue(6 h, 20 tenants): queue every open alert of the tenants due
  loop Dequeue(200) until the deadline
    P->>ST: plan, Vuln, AlertByVuln, AffectedAssets(tenant, vuln)
    P->>P: Score, LevelFor(settings), state transitions
    P->>ST: SaveAlert(alert, assets), or HostCloseReasons + ResolveAlert when no host is left
  end
  P->>ST: TenantsWithPendingImmediate(200)
  P->>N: flush per touched tenant: quiet hours, override, 5 per hour, one N more per hour
  P->>N: digests at digest_hour local, outbox emerging_threat_digest, in-app, e-mail in member scope
```

- A plan that fails is re-queued after the loop (not inside it), so a persistent failure cannot spin
  until the deadline. Items left when the budget ends are put back.
- `plan` skips a tenant whose module `threat_intel` is off or whose alerts are disabled, and a
  tenant not yet baselined (the baseline covers it).

### Alert lifecycle (`plan`, triage routes)

```mermaid
stateDiagram-v2
  [*] --> Open: plan, affected asset inside the active window (state new)
  Open --> Open: POST state new, acknowledged or remediating, permission findings triage
  Open --> NotAffected: POST state, reason required, every asset in scope (else 409)
  NotAffected --> Open: plan, suppression expired (180 d), possible became confirmed, or KEV added (ReopenedBy), state new
  NotAffected --> Open: POST state new, acknowledged or remediating
  Open --> Resolved: plan, no affected host left (fixed, asset_gone, out_of_scope, no_longer_matches), or ResolveVuln (rejected_upstream)
  Resolved --> Open: plan, affected again (state new, NotifiedLevel reset), or POST state
  note right of Open
    new, acknowledged or remediating
  end note
```

- `ValidateTransition` accepts `new`, `acknowledged`, `remediating` and `not_affected` from any
  state (no source-state check); `resolved` is set only by the planner. A `not_affected` decision
  on a KEV vulnerability is audited at high severity. The planner's `SaveAlert` refuses to
  overwrite a triage decision made after it read the alert (`ErrStale`) and plans it again.

### Keeping alerts current

An alert is planned again whenever something it depends on may have changed, not only when a new
public event arrives (migration `threat_alert_reconcile`):

- **Finding changes:** statement triggers on `findings` queue the organization's alert of the
  finding's CVE when a finding with a CVE is inserted or its status changes (a person, a scan, the
  matcher, the out-of-scope pass), and on a status change also every alert that holds the finding.
  One queue insert per statement, not per row. A finding seen only on a branch that does not count is
  not affected exposure ([branch-only-findings.md](branch-only-findings.md)); when a counting branch
  sees it, its CVE is queued even if the organization has no alert for it yet.
- **Host changes:** a trigger on `assets` queues the alerts that hold an asset when its status changes
  (archived, restored) or before it is deleted.
- **Periodic re-plan:** every run, `ReconcileDue` queues every open alert of up to 20 organizations not
  re-planned for six hours (`threat_alert_tenant_state.reconciled_at`), oldest first. KEV, EPSS and
  severity changes, and anything the triggers do not see, reach open alerts within six hours.
- A re-plan updates the stored facts, score, level and host counts. It sends a message only for what
  sends one anyway (a new urgent alert, possible becoming confirmed, a new host or a stronger tier),
  never for a lower score or fewer hosts.
- The run log counts the alerts queued by the re-plan (`reconciled`) and the alerts closed by reason
  (`closed_by_reason`).

**Close reasons.** When no host is affected any more, the alert closes with the reason most of its hosts
left for (`threatalert.CloseReasonFor`, a tie goes to the first in this list):

| Reason | A host counts here when |
|---|---|
| `fixed` | its finding was resolved as fixed or mitigated, or resolved with no recorded reason |
| `asset_gone` | the asset was archived or deleted, or its finding was closed as an obsolete asset |
| `out_of_scope` | its finding was closed because the asset went out of scope |
| `no_longer_matches` | anything else: the advisory's range narrowed, the finding was closed as a false positive, a duplicate or an accepted risk, or the product is no longer seen |

Only `fixed` is a fix: the digest counts it apart from the other closes. The hosts an alert held stay on
it when it closes (they were deleted before), so a closed alert still shows what it affected and the
scoped list and digest still count it. Alerts closed before this change keep their `fixed` reason.

### Level (`threatalert.LevelFor`)

```mermaid
flowchart TD
  B["Score: (exploitation + severity + exposure + freshness) x confidence<br/>confidence 1.0 confirmed, 0.8 likely, 0.5 possible, max 100<br/>exploitation: KEV, CISA SSVC active, or card vendor-confirmed / in the wild 40, card weaponised 30,<br/>card public PoC, CISA SSVC poc or EPSS >= 0.5 20, EPSS >= 0.1 10"] --> I{"Total >= immediate_threshold (70)<br/>and Exploitation >= 20?"}
  I -- yes --> T{"tier confirmed, or include_possible_in_immediate,<br/>or KEV on an internet-facing possible asset?"}
  T -- yes --> IM["immediate"]
  T -- no --> C
  I -- no --> C{"CheckNeeded: possible tier, critical, public exploit<br/>(KEV or card), internet-facing crown-jewel possible asset?"}
  C -- yes --> IM
  C -- no --> D{"Total >= digest_threshold (35)<br/>or minimum severity passes the matching policy?"}
  D -- yes --> DG["digest"]
  D -- no --> L["listed"]
```

## Advisory cards (shipped)

Cards arrive as the `cards` stream of the signed intel side manifest
(`intel-cards.jsonl.gz`, format `openctem.advisory-card/v1`), next to KEV and
EPSS. RFC-117 §3.5 has the rules; the path:

```mermaid
flowchart LR
  M["intel.manifest.dsse.json<br/>VerifyIntelManifest (pinned root, sequence)"] --> W{"cards file SHA-256 differs from the last applied?"}
  W -- no --> S["skip (nothing to download)"]
  W -- yes --> P["ParseIntelCards: size, SHA-256, format v1,<br/>advisory.Decode + Validate per card, ids ascending"]
  P --> A["AdvisoryCardRepository.Apply (one tx):<br/>higher revision, or a same-revision withdrawal, replaces; every revision body kept,<br/>vuln_events card_published / card_updated / card_withdrawn"]
  A --> F["planner fan-out: CardsGrouping maps the card's CVEs to the card id"]
  F --> PL["plan(card): cardVuln (card facts + strongest KEV/EPSS/CVSS of its CVEs),<br/>AffectedAssets (findings, version-less, card ranges),<br/>GroupedTriage, ResolveGrouped (grouped_into_card, note kept)"]
```

Tables (platform-wide, public facts, no tenant column): `advisory_cards`
(current revision, `body` is the validated card), `advisory_card_revisions`,
`advisory_card_vulns` (grouped ids), `advisory_card_products` (catalog keys,
joined to `software_products` at read time), `advisory_card_stream` (the last
cards file applied: SHA-256, sequence, data date). `threat_alerts.grouped_into_card`
holds the card a vulnerability's alert was grouped into. A `reported` card
(fast lane) alerts only: no exploitation score, no grouping (RFC-117 §3.5).

The importer's status metadata reports a refused cards stream in
`intel_error` (`cards: ...`); a platform without a card store lists it in
`intel_skipped`.

## Vulnerability event log (shipped)

- Table `vuln_events`; emitter state `vuln_event_state`; cursors
  `vuln_event_cursors` (`corpus`, `kev`, `epss`, `planner`). No tenant column
  in any of them.
- `internal/app/vulnevent.Emitter`:
  - `EmitCorpus` after every import, in the import controller's run. It
    reads the CVE records whose `synced_at` passed the cursor (keyset
    `(synced_at, cve_id)`, pages of 1000), compares each with its stored
    state (`vulnevent.Diff`) and writes events, states and the cursor in one
    transaction. The first run only records the state. A lower severity
    emits `severity_down`; a rejected or withdrawn record published again
    emits `unrejected`.
  - `EmitKEV` after every KEV refresh: catalog CVEs not marked `in_kev` emit
    `kev_added`; CVEs that left the catalog emit `kev_removed`.
  - `EmitEPSS` after every EPSS refresh: tracked CVEs whose band (0.1, 0.5)
    rose emit `epss_crossed`; those whose band fell emit `epss_dropped`.
  - `EmitSSVC` after every import (the import controller): tracked CVEs whose
    CISA SSVC exploitation rank rose (none 0, poc 1, active 2) emit
    `ssvc_raised`. Nothing happens until a stream was applied, the first call
    after that only records the ranks (the baseline), and a later call runs
    only when a newer stream was applied since.
  - `Prune`: events older than two years.
- The emitter compares stored state, so a sync an operator runs by hand is
  picked up by the next scheduled run, and a replay emits nothing.

### Silent events

`kev_removed`, `severity_down` and `epss_dropped` lower urgency
(`vulnevent.SilentKinds`). The planner fans them out like any event, so the
open alerts of the vulnerability are planned again within a minute: the KEV
mark, the score and the level follow the new facts. They never open an alert
(they do not count toward the active window), never become the alert's last
event, and never send a message. They show in the alert's history.
`unrejected` is material: the alerts the rejection closed are planned again
and reopen while hosts are affected.

## KEV refresh (shipped)

- `kev-refresh` controller, hourly, exclusive. The request repeats the last
  response's `ETag` / `Last-Modified` (kept per URL in the `kev` sync status
  metadata under `validators`). A 304 marks the sync successful and skips the
  upsert, the prune, the priority recompute and the escalation.
- `threat-intel-refresh` keeps the daily EPSS refresh.

## Alerts (shipped)

Tables (migration `threat_alerts`): `threat_alerts` (unique per organization
and vulnerability), `threat_alert_assets` (composite foreign keys to the
organization's alert and asset), `threat_alert_queue`,
`threat_alert_tenant_state` (baseline, last digest, last overflow message).

Planner (`internal/app/threatalert.Planner`, controller
`threat-alert-planner`, every minute, exclusive, 2-minute budget):

1. **Fan-out.** Events after the planner cursor, in id order; an id gap
   younger than fifteen minutes is waited for (a transaction may still commit:
   a large KEV or EPSS sync under load can take minutes). An older gap is
   skipped for good; the run counts the skipped ids (`skipped_event_ids` in the
   run log) and logs a warning with the ids around it.
   Each event queues the organizations with an open finding for the
   vulnerability or a possibly affected asset (`asset_software` whose
   version did not parse or is unknown, on a product the CVE names). The
   organizations of a whole page of events (500) come from one query, so a
   large feed import costs one lookup per page, not one per event. A
   `rejected` event resolves every open alert of the CVE
   (`rejected_upstream`), after the events before it are queued. Each pass
   also resolves any alert still open for a CVE whose record is rejected or
   withdrawn (the alert was written after the rejection, or while it was being
   resolved), with the same reason; alerts are resolved, never deleted, so the
   history stays. Until it is closed, the alert's detail says `rejected: true`
   and its recommended action is `no_action`.
2. **Baseline.** Organizations never planned (all of them when the feature
   ships, every new one later) get the alerts of the active window (an event
   in the last 30 days, a KEV addition in the last 90) with nothing sent at
   once, and one baseline digest. Organizations with alerts off are
   re-checked hourly.
3. **Plan** each queued (organization, vulnerability): the alert opens only
   inside the active window; affected assets are the open findings
   (confirmed, or likely below 80% match confidence) and the possibly
   affected assets, at most 20,000 per alert (confirmed and likely first; an
   alert planned on the first 20,000 only is logged and counted as
   `truncated` in the run log); the score and the level follow RFC-117 §3.2; no
   affected asset left resolves the alert (`fixed`); a suppression is lifted
   when it expires, by a stronger match, or by a KEV addition when the
   reason allows it. An alert already announced goes into the next digest
   again only when it reaches further: a host it did not hold, or a host in
   a stronger tier (`threatalert.HostsGrew`, see "Counting hosts").
4. **Send** pending immediate alerts: quiet hours hold all but the override
   score and bundle at the end of the window; at most five messages an hour,
   then one "N more" message (at most one an hour).
5. **Digest** at the organization's digest hour in its time zone, once a
   day, when something is pending (or the baseline is due): outbox
   `emerging_threat_digest`, in-app to administrators, e-mail to members
   whose `email_digest` preference is `daily` (or `weekly`, Mondays, seven
   days). Console notices, urgent ones too, and mails are decided and counted
   within the reader's data scope; a scope that cannot be resolved gets none
   (fail closed).

Matched findings: `vulnmatch.Service` queues the vulnerabilities of the
findings it inserts (`SetAlertQueue`); they are announced by the alert.
The per-finding priority-escalation message is skipped when an open,
announced alert of a CVE in KEV covers the finding
(`OutboxPriorityChangePublisher.SetAlertCoverage`).

Messages carry the vulnerability id, the catalog product (control
characters and channel markup stripped, length capped), why now (KEV,
ransomware use, EPSS, severity) and the host counts in the console's words
("3 hosts confirmed, 1 likely, 2 possibly affected, 2 internet-facing", zero
parts left out; `HostCounts.Sentence`). Host names only with
`asset_names_in_messages` (at most five, each host once). The outbox metadata
carries `confirmed`, `likely`, `possible` and `internet_facing` as host
counts. Each outbox entry lists the affected asset ids for the delivery
resolver (private program routing).

## API (shipped)

| Route | Gate | Data scope |
|---|---|---|
| `GET /api/v1/emerging-threats` | `findings:vulnerabilities:read` | alerts with an asset in scope; host counts (`confirmed_hosts`, `likely_hosts`, `possible_hosts`, `internet_facing_hosts`), crown jewels (`critical_hosts`), the best product (`product`, `product_count`) all over in-scope assets |
| `GET /api/v1/emerging-threats/{id}` | `findings:vulnerabilities:read` | 404 without an asset in scope; the same host counts; assets in scope (`assets`, one entry per asset) and the same assets as one row per host by tier (`asset_groups`, see below); `can_suppress` |
| `POST /api/v1/emerging-threats/{id}/state` | `findings:triage` | not affected needs every asset in scope (409) |
| `GET /api/v1/emerging-threats/{id}/response` | `findings:vulnerabilities:read` and `findings:remediation:write` | 404 without an asset in scope; plans over the open findings in scope (see "Start response") |
| `POST /api/v1/emerging-threats/{id}/response` | `findings:vulnerabilities:read` and `findings:remediation:write` | the same; the campaign and task services apply the caller's scope as for a manual create |
| `GET, PUT /api/v1/organization/settings/emerging-threats` | administrator | organization settings, audited |

**Views.** Every figure and list reads one relation
(`postgres/threat_alert_view.go`): what the viewer sees of each alert.
`view=affected` is the open alerts with a confirmed or likely host in scope,
`view=unsure` the open alerts whose hosts in scope all have an unknown version,
`view=closed` the resolved and not affected ones (newest first). An alert is in
exactly one. `summary` counts the three (`affected`, `unsure`, `closed`)
whatever view is asked for; its other figures count within the open view asked
for, so each tile equals the list it opens. A `state` outside the view answers
400. Without `view` the list answers every alert of the `state` filter.

**Limited data scope.** When some of an alert's assets are outside the viewer's
scope, its level, score, score parts, tier, product and title are computed from
the visible ones with the planner's rule and the organization's thresholds.
`TestEmergingThreatUrgencyInScope_DB` compares the SQL with
`threatalert.Score` and `LevelFor`: change them together. The detail, the
filters, the search and the mail digest follow the same relation.

Each row says since when the organization knows (`created_at`) and, once
closed, when and why (`closed_at`, `state_reason`).

List filters: `level`, `state` (open by default), `tier`, `exposure=internet`,
`kev=true` (known exploited), `search` (CVE id or title). Each row carries the
score breakdown (`ets_breakdown`). The score and its parts never disagree:
`ets_breakdown` is sent only when its parts give `ets` (the points times the
confidence, rounded, at most 100, equal to the stored total and score;
`Breakdown.Explains`), and is `null` otherwise, for example on a row stored
with a score but no parts; the console then says the parts were not recorded
instead of showing parts of 0 beside the score, and the recommended action
takes its exploitation points from the vulnerability. The summary counts the open alerts by
level, `new` (not triaged yet), `kev` and `internet_facing`.

Routes are behind the `threat_intel` module; the planner skips organizations
with the module off or alerts disabled. Remediation work from an alert is
made by "Start response" (below).

Settings (`settings.emerging_threats`): `disabled`, `immediate_threshold`
(60-90, 70), `digest_threshold` (20-60, 35), `digest_hour` (0-23, 8),
`quiet_hours` (`enabled`, `start_hour`, `end_hour`), `quiet_override`
(70-100, 90), `include_possible_in_immediate`, `asset_names_in_messages`.
Audit: `tenant.emerging_threats_updated`, `emerging_threat.state_changed`
(high when a KEV CVE is marked not affected).

## Start response (shipped)

"Start response" turns an alert's open findings into remediation work
(`internal/app/threatresponse`). The preview
(`GET /api/v1/emerging-threats/{id}/response`) and the start (`POST`, body
`{"due_date": "YYYY-MM-DD"}`, optional) use the same plan:

- Only the alert's open, non-pentest findings in the caller's scope that are
  in no active task. A finding stays in at most one task: findings another
  task holds are left there and listed as `skipped`.
- One task per owner: the asset's first primary owner team, else its first
  primary owner person who is a member, else one "No owner" task. Task
  title: `<CVE>: <owner>`.
- Two or more tasks, or any P0 finding: a remediation campaign
  `<CVE> response` (priority critical for P0 or known exploited, else high;
  tags `emergency`, `threat-alert`), made active, holding the tasks. A
  campaign holds tasks, never findings. One owner: one task, no campaign.
- The due date: by default the earliest finding deadline (never before
  today), else 14 days for a known exploited vulnerability and 30 otherwise;
  never in the past. It is the campaign's due date, which caps every task's
  deadline (campaign due dates only move earlier), or the single task's
  deadline.
- Every task of a response shares one remediation action; the response is
  stored in `threat_alert_responses`, one row per alert. A second start
  answers `200` with `already_existed` and the existing campaign or task;
  two starts at once: one makes the work, the other gets `409` (the claim is
  one statement; a claim older than five minutes is stale). A start whose
  campaign or task was deleted may start again.
- A task that cannot be created (for example its owner cannot see the
  findings and the caller lacks `findings:assign`) is listed in `failed`
  with its reason; the others are kept. When none is created, the empty
  campaign is removed.
- Later matches: when the person who started it sees every asset of the
  organization, the controller `threat-alert-responses` (every 10 minutes)
  adds the alert's new open findings to their owner's open task of the
  response, as the platform (at most 200 a day per response, the auto-join
  cap); a new owner gets a new task in the campaign (for a task response,
  under the same action, with the same deadline). The platform never extends
  an owner's access: such a task is not made. Tenants with remediation off
  are skipped. Only an open alert joins more:
  a resolved or not affected one keeps its hosts, and its tasks stay as they are.
- Audit: `emerging_threat.response_started` (mode, tasks, findings, failed,
  skipped, auto-join, campaign id); the campaign and each task are audited by
  their own services.
- Jira: the campaign is an ordinary remediation campaign, so "Create epic" on
  the campaign and the task issue rules work as for a manual one.

Left out on purpose: a one-owner response does not become a campaign when a
second owner appears later (the new owner gets their own task).

## Counting hosts (shipped)

Every number an alert shows counts hosts, and "confirmed" means confirmed
only: likely (a version match below 80% confidence) is its own number.

- **One definition.** `threatalert.HostKey` names the host row of an affected
  asset: the host of an asset named by a URL (scheme and default port ignored,
  case-insensitive, a trailing slash and a trailing dot ignored, an IPv6
  literal in brackets), or the asset itself for any other asset. The rows of
  the alert page (`GroupByHost`), the counts (`CountHosts`), the growth rule
  (`HostsGrew`) and the sentence of a message (`HostCounts.Sentence`) all use
  it.
- **What is counted.** Confirmed, likely and possible are the host rows of
  each tier, exactly the rows of the alert page (a host with services in two
  tiers is a row in each). Internet-facing and crown jewels count each host
  once: hosts with a service that is internet-facing, hosts with a service of
  criticality "critical".
- **Where.** The planner stores the organization-wide counts on the alert
  (`threat_alerts.confirmed_assets`, `likely_assets`, `possible_assets`,
  `internet_facing_assets`: the column names are older than the rule, their
  comments say hosts) and the key of each asset (`threat_alert_assets.host_key`).
  The list, the detail and the digest count distinct keys over the caller's
  in-scope assets (`viewerCountsSQL`), so a member with a data scope counts
  only hosts they can see and organizations never mix. Immediate messages read
  the stored counts; the e-mail digest is counted within each recipient's
  scope.
- **Growth.** An announced alert is announced again only for a host it did
  not hold when it was last planned, or a host whose strongest tier got
  stronger. One more port of a known host is not growth.
- **The score does not count.** Exposure points are the best single affected
  asset (internet-facing, crown jewel), never a sum, so several services of
  one host never raised a score. They stay per service: folding a host's
  services would raise the score of a host whose services differ in exposure
  or criticality, and so page people for a change of counting.
- **Alerts planned before** (migration `threat_alert_host_counts`): at start
  the API fills the host key of every alert asset without one and recomputes
  the stored counts of those alerts (`postgres.BackfillThreatAlertHosts`:
  batches of 100 alerts, one short transaction each with a 30 s statement
  limit, one replica at a time, idempotent). Nothing else of an alert changes
  and nothing is sent again; the next message for an alert says its numbers
  in the new words. Until a row is filled it counts as a host of its own.
  The key follows the asset's name at plan time: a renamed service is
  regrouped when its alert is planned next.

## Console (shipped)

- **Prioritization > Emerging threats** (`/emerging-threats`): a triage
  queue. Levels read as priorities: immediate is **Act now**, digest **This
  week**, listed **Watch** (the tooltip names the notification cadence; API
  values are unchanged). Five filter tiles (Act now, Untriaged, This week,
  Known exploited, Internet-facing); one toolbar with the state token, search,
  the filter panel (priority, match, known exploited, internet-facing) and
  Display; one compact row per threat: CVE and in-scope product, priority,
  score (breakdown on hover, only when its parts give the score), exploit (KEV and ransomware; the EPSS figure as
  "Exploit chance" only without KEV), affected hosts in words ("3 hosts
  confirmed", "+1 likely", "+2 possibly affected", then internet-facing and
  crown jewels; zeros left out), state, last change, and a
  row menu (view, open page, acknowledge, remediating, reopen).
- A row opens a drawer: recommended action, score, hosts confirmed (likely
  and possibly affected beside it), internet-facing and crown-jewel hosts,
  why it is ranked (score parts, and a sentence saying how the points make
  the score: every point counts when the version is confirmed, else the
  share that counts), exploit status with the disclosure date,
  affected products by version (hosts per version), the most important hosts
  (one row per host with its services), what changed, and every action,
  including **Scan affected assets**
  (`scans:write` and `scans:execute`: the quick-scan dialog over the
  affected domains, subdomains and IP addresses, scope-checked before it
  starts). The alert page keeps the full asset table and timeline. The
  drawer uses the shared quick-view frame: the CVE, one line under it with
  the state, priority and exploit chips and the product, one main action,
  and every other action in the header's More menu (a bottom sheet on a
  phone). The score parts are one row each with a bar of the points the part
  gave against the most it can give (exploitation 45, severity 25, exposure
  30, freshness 10), then the confidence multiplier and the total.
- The alert has one main action, the next step for its state: **Create
  remediation task** while it is open and has findings to plan (**Scan
  affected assets** first when the version is not certain), **Acknowledge**
  for a new alert with nothing to plan, **Mark remediating** for an
  acknowledged one, **Scan affected assets** while remediating (to check the
  fix), none once it is closed. On the alert page the other actions are
  buttons beside it from 1280 px and one **More actions** menu below (phone,
  tablet, a laptop with the sidebar open); the drawer always uses the menu.
- The alert page lists the affected hosts in one table grouped by tier, each
  group shown only when it has a row: **Confirmed affected**, **Likely
  affected**, **Possibly affected (version unknown)**. A group's count is its
  rows. A row is a host: a host that serves several ports has one service
  asset per port, each named by its URL (`http://host`, `https://host`), and
  those assets share the host's row. The row shows internet-facing when any
  service is, the highest criticality, the distinct products and versions, and
  each service as a link to its own asset with its own finding and task
  links. An asset that is not named by a URL is a row of its own. On a phone
  the rows are cards under the same group headers.
- The rows come from the API (`asset_groups`), computed by
  `threatalert.GroupByHost` from the in-scope assets of the detail read: same
  organization, same tier, same host of the name (scheme and default port
  ignored, case-insensitive, trailing slash ignored; an explicit non-default
  port and a path stay in the service's label, for example `https:8443`).
  The host is read from the asset's name because a stored relationship from a
  service to the asset that exposes it exists only when a report carried one,
  and several assets can expose one service.
- Triage (`findings:triage`): acknowledge, remediating, reopen, not affected
  (reason required; hidden with a hint when assets are outside the viewer's
  scope). **Create remediation task** (`findings:remediation:write`) from the
  open findings not yet in a task; findings in a task are listed, not moved.
- **Settings > Emerging threats** (administrators): every setting above.
- Code: `web/src/features/emerging-threats/`, strings in
  `web/src/lib/i18n/dictionaries/{en,vi}/emergingThreats.json`.

## Key files

| File | What |
|---|---|
| `pkg/domain/vulnevent/event.go` | kinds, `Diff`, `EPSSBand`, the store interface |
| `internal/app/vulnevent/emitter.go` | the emitter |
| `internal/infra/postgres/vuln_event_repository.go` | persistence, KEV and EPSS comparison in SQL |
| `internal/infra/controller/threat_intel_refresh.go` | hourly KEV, daily EPSS |
| `internal/infra/controller/vuln_feed_import.go` | import, then corpus events |
| `pkg/domain/threatalert/` | alert, score, level, store interfaces |
| `internal/app/threatalert/planner.go`, `notify.go` | planner, delivery, digest |
| `internal/app/threatalert/service.go` | list, detail, triage |
| `internal/infra/postgres/threat_alert_repository.go`, `threat_alert_read.go` | persistence, scope-filtered reads |
| `internal/infra/http/handler/emerging_threat_handler.go`, `routes/emerging_threats.go` | API |
| `pkg/domain/tenant/emerging_threat_settings.go` | settings |
| `pkg/domain/advisory/card.go` | advisory card format, validation, version placement, `Exploitation` |
| `pkg/vulnbundle/cards.go`, `internal/app/vulnfeed/intel.go` | cards stream parsing and import |
| `internal/infra/postgres/advisory_card_repository.go`, `threat_alert_cards.go` | card storage, card-keyed alert reads |
