# Exposure taxonomy and monitoring state

How the external attack surface presents exposures and assets: a fixed display
category per exposure type, a one-line description, an `in_progress` state, the
analyst severity override, and one derived monitoring state per asset.

Status: **shipped** (display categories, summaries, `in_progress`, severity
override, monitoring state). Producers for three of the new exposure types are
**planned** (see "Planned").

Key files:

- `pkg/domain/exposure/display.go`: display categories, `SummaryOf`.
- `pkg/domain/exposure/severity_override.go`: override, restore, provenance.
- `pkg/domain/exposure/value_objects.go`: event types, states and transitions.
- `internal/app/exposure/taxonomy.go`: `StartProgress`, `ChangeSeverity`, category filter and counts.
- `pkg/domain/asset/monitoring_state.go`: monitoring states and their precedence.
- `internal/infra/postgres/asset_scope_status.go`: `assetMonitoringStateSQL`, `MonitoringStates`.
- Migration `20261030200514_exposure_taxonomy_progress_severity`.

## Display categories

`exposure.EventType` stays the taxonomy. Each type maps to exactly one display
category, so the "by type" counts on the Exposures view are stable:

| Category | Event types | Producer today |
|---|---|---|
| `exposed_ports` | `port_open`, `port_closed`, `service_detected`, `service_changed`, `risky_service_exposed` | port scans, service detection (`service-kinds.md`) |
| `web_interfaces` | `web_interface_exposed` | template scanner info matches (panels) |
| `exposed_apis` | `api_exposed`, `api_removed` | API discovery |
| `ai_services` | `mcp_server_exposed` | planned |
| `web_application` | `misconfiguration`, `header_missing` | web scans |
| `ssl_tls` | `ssl_issue` (a certificate authority problem is a reason of `ssl_issue`) | TLS checks |
| `certificates` | `certificate_expiring`, `certificate_expired` | certificate monitoring |
| `hijackable_subdomains` | `dangling_cname`, `dangling_ns`, `subdomain_takeover` | EASM DNS checks, takeover templates |
| `email_security` | `email_security_weak`, `mail_server_blocklisted` | SPF and DMARC checks; blocklist planned |
| `cloud_storage` | `bucket_public`, `bucket_private` | planned |
| `code_repositories` | `repo_public`, `repo_private` | planned |
| `credentials_data` | `credential_leaked`, `sensitive_data_exposed` | credential imports |
| `dns` | `subdomain_discovered`, `subdomain_removed`, `dns_change`, `domain_expiring`, `domain_expired` | discovery, [domain registration check](easm-domain-expiry.md) |
| `lookalike_domains` | `lookalike_domain` | lookalike monitoring |
| `identity` | `identity_mfa_gap`, `identity_stale_principal`, `identity_overprivileged` | identity sources |
| `other` | `custom` and any unknown type | imports, template scanner info matches (technology, WAF) |

`exposure.Categories()` marks which categories have a producer (`Produced`).
The web shows a category in the summary strip only when it has a producer or
exposures, so empty placeholders never appear.

API: every exposure carries `display_category`; `GET /exposures?category=` filters
by category (ANDed with `event_type`; an unknown category is a validation
error); `GET /exposures/stats` returns `by_category`, and `scanned`: whether anything was scanned yet ([asset-last-scan.md](asset-last-scan.md)).

## What the attack surface counts

The figures about the external attack surface (`GET /api/v1/easm/summary`, the
change feed) and the list behind them
(`GET /api/v1/attack-surface/exposures?on_surface=true`) share one definition,
`pkg/domain/exposure/surface.go`:

- **Types.** Every declared type that the platform produces today
  (`exposure.SurfaceEventTypes`). `UnproducedEventTypes` holds the rest. A test
  reads the code for producers, so a type that gains one and is not moved fails
  the build, and so does a listed type that nothing produces.
- **Assets.** Exposures on attributed assets, and exposures with no asset.
  Deleted assets, assets out of the reader's data scope and assets that are not
  attributed (discovered, waiting for review, candidate, rejected, a provider's
  address) are not counted.
- **Waiting for review.** Open exposures on `needs_review` and `candidate`
  assets are counted apart (`exposures.waiting_review`) and shown as
  "N more exposures on assets waiting for review", with a link to the queue.

## Template scanner info matches

A template scanner (nuclei) reports an info match for what a host shows rather
than what is wrong with it: the technology it runs, a login panel, its TLS and
header posture, a WAF in front of it. Filed as findings they bury the
vulnerabilities; not run at all, a scan of a well-kept host reports nothing.

Most of these matches are facts about the asset: the template facts mapping
([template-facts.md](template-facts.md)) stores technologies, header posture
and web surface entries where they belong and takes those matches out of
the findings. What is left (panels, exposed consoles, and templates the
mapping does not name yet, counted as `info_unmapped`) is filed as follows.

At ingest (`internal/app/ingest/info_matches.go`) the info-severity findings
of a tool that implements `vuln.templates` or `dast.web` leave the report
before finding ingest and become info exposures of their assets
(`exposure.NewTemplateMatchEvent`, source `template_scan`):

| Template tags or id | Event type |
|---|---|
| `panel`, `login` | `web_interface_exposed` |
| `ssl`, `tls` | `ssl_issue` |
| `headers`, `header`, an id with `security-headers` | `header_missing` |
| `spf`, `dmarc`, `dkim`, `mail` | `email_security_weak` |
| `misconfig`, `exposure`, `config` | `misconfiguration` |
| anything else (a template the mapping does not name) | `custom` |

A mapping entry of class `exposure` may set the type itself.

One exposure per template, matcher and URL on an asset: the header template's
ten matchers are ten exposures, and a match seen again bumps its exposure's
last seen (a resolved one is reactivated, a false positive stays closed). The
URL keeps scheme, host, port and path only (a query string can carry a
token); every value is single-line and capped. Only matches the finding
pipeline would accept move: an asset that is excluded, outside the bound
job, outside the uploader's scope or not resolved keeps its findings, refused
there as before.

#### When a match cannot be stored

Every match of a report ends as an exposure (or an asset fact), as a finding,
or in a report that runs again:

- **R1.1** A match no exposure can be built from, or that the store refuses for
  good, stays a finding of the same report.
- **R1.2** Only that match stays. The others become exposures.
- **R1.3** The receipt outcome `exposure` counts the matches stored as an
  exposure or a fact. With the matches that stayed findings the counts add up
  to what the report held.
- **R1.4** A transient store error (a lost connection, a timeout, a lock) stops
  the ingest at that match: nothing of the report is refused, no receipt is
  written, and the report runs again.
- **R1.5** A report that runs again creates no second exposure, finding, held
  item or announcement.
- **R1.6** The step run counts the matches of a report once, after its receipt
  is written. Known limit: when the outcome of a segment cannot be recorded
  after that, the segment runs again and its step count grows a second time.
- **R1.7** The matches that stayed findings are logged in one line per report:
  how many, the first cause and at most five rule ids.

Tests: `tests/integration/ingest_info_match_storage_test.go`,
`tests/integration/ingest_info_match_rerun_test.go`.

Each scan step run counts them (`scan_run_steps.info_observations`, shown on
the run map as "N info observations" and returned on step runs), so a run that
found no vulnerability still shows what it saw. An organization that wants
them as findings turns on `info_matches_as_findings` in the attack surface
settings (`PUT /api/v1/easm/settings`, `settings:write`).

### Findings filed before

Info matches filed as findings before this (severity `none` until info became
`info`) would stay open forever: no scan reports them as findings again. Two
rules cover them:

- A covered scan whose info matches went to exposures never auto-resolves an
  informational finding of its tool (`CoverageQuery.KeepInformational`): not
  reporting it as a finding proves nothing, and closing it as fixed would
  count a fix that never happened.
- `refingerprint -info-exposures [-tenant <id>] [-apply]` moves them as ingest
  moves a new match: the asset gets the same exposure event (same fingerprint,
  so the next scan bumps it instead of filing a second one), with the
  finding's first and last sighting; the finding is resolved with the closure
  reason `reclassified_exposure` (verification `none`, never counted as fixed:
  `ClosureReason.IsObsolete`, `RemediatedSQL`), severity `none` becomes
  `info`, and its timeline entry names the exposure event and the old
  severity. One `findings.reclassified` audit entry per tenant changed. The
  finding row, comments, evidence and history stay. A stored finding holds
  only the last matcher it was seen with (the finding identity has no
  matcher), so it becomes that matcher's exposure; the next scan adds the
  other matchers.
- Held, never moved, and counted in the report: a finding with an active
  ticket link or a work item (a move must not close or change a ticket), in
  an open remediation task, or with a pending status approval or closure
  proposal. An organization with `info_matches_as_findings` on is skipped.
- Dry run by default, idempotent, batched (`-batch`, one transaction per
  batch), tenant-scoped. Recovery: `-info-exposures -down -apply` reopens
  each moved finding to the status and severity its timeline entry recorded
  and removes the exposure events the move created that nothing touched since.

## One-line summary

`exposure.SummaryOf` renders a sentence from the type and the details, for
example "Port 6379 (Redis) is open to the internet". The API returns
`summary: {text, variant, args}`: the English text, plus the variant (which
sentence form was used) and the values, so the web renders the same sentence in
the viewer's language with `exposures.summary.<type>[.<variant>]` keys. Details
come from producers and are untrusted: only strings and whole numbers are used,
control characters are removed, each value is capped at 120 characters, the
summary is built from the redacted details (a leaked secret never reaches it),
and clients render it as text. Without the values a sentence needs, the
summary is the title.

## The in_progress state

`in_progress` means someone is working on the exposure; it is still open.
Transitions: `active ⇄ in_progress`, and either to `resolved`, `accepted` or
`false_positive`. `POST /exposures/{id}/start-progress` (`findings:write` and
`findings:exposures:triage`) sets it; `POST /{id}/reactivate` moves it back to
active. Every reader of open exposures counts both states
(`exposure.OpenStates`, `OpenStatesSQL`): the risk snapshot, the EASM summary,
the asset merge rank, the EASM alert reappearance check, and every automatic
resolution (closed port, rejected name, DNS check), which records the state the
exposure was really in.

## Severity override

`PATCH /exposures/{id}/severity` with `{severity, reason}` sets the effective
severity as an analyst decision; an empty `severity` removes the override. It
needs `findings:severity` and `findings:exposures:triage`, a reason (at most
1000 characters), and is audited as `exposure.severity_changed`.

Storage: `exposure_events.severity` stays the effective severity, so every
filter, count and dashboard is unchanged. Next to it, `source_severity` (what
the producer reported while an override stands), `severity_override_reason`,
`severity_overridden_by` and `severity_overridden_at` (NULL = no override).
A re-sighting while an override stands updates `source_severity` only, so a scan
never reverts the analyst.

Threat model:

- *Hiding risk by lowering severity.* The reported severity is kept and shown
  next to the override; the change needs a reason and is audited.
- *Lowering severity to skip the second approver.* The four-eyes rule on
  accepting or dismissing a high or critical exposure reads the peak severity,
  which only rises: an override pins the peak first, the stored peak is raised
  to the highest of the stored peak, the severity before the change and the
  reported severity, and re-sightings keep raising it.
- *Cross-tenant or out-of-scope change.* The exposure is loaded by tenant and id
  and checked against the caller's data scope; another tenant's exposure, or one
  on an asset outside the caller's scope, answers 404 and is not changed (DB
  tests `TestExposureTaxonomy_*`, `TestDataScope_*`).

## Exposure Items view

Attack surface > Exposure items (`/attack-surface/exposures` in the web console)
is every exposure of the organization with the asset it is on, one table:

- `GET /api/v1/attack-surface/exposures` lists exposures through the list query
  contract (registry `exposure_items`, `pkg/domain/exposure/items.go`): filters
  `severity`, `state`, `event_type`, `category` (the display category),
  `source`, `asset_id`, `asset_name`, `asset_type`, `asset_monitoring_state`,
  `primary`, `severity_overridden`, `first_seen`, `last_seen`, a search over
  the title and the asset name, and sorts on `severity` (by rank), `state`,
  `event_type`, `asset_name`, `first_seen`, `last_seen`. Each row is the
  exposure response plus `asset_name`, `asset_type`, `asset_monitoring_state`
  and `asset_primary`.
- `GET /api/v1/attack-surface/exposures/stats` counts the same filtered set by
  severity, display category and state (the summary strips).
- `GET /api/v1/attack-surface/exposures/assets` folds the filtered set into one
  row per asset (counts per severity, highest severity, first and last seen),
  most severe first: the group-by-asset view. Exposures without an asset are
  left out of it.

All three need `findings:read` and `findings:exposures:read` (the gate of
`GET /exposures`) and the attack surface module. The web console opens on the
open exposures (active and in progress) of monitored assets; the filters can
widen to every state and every asset. Writes are the typed exposure commands
(`start-progress`, `resolve`, `accept`, `false-positive`, `reactivate`,
`PATCH /severity`), so the four-eyes rule and the audit log apply unchanged; the
severity cell opens the override dialog for a caller holding `findings:severity`
and exposure triage. The export is the CSV of the filtered list (at most 2000
rows, every cell formula-safe).

**Isolation.** Every read compiles the filter for the caller
(`filterspec.CompileFrom`): the tenant predicate first, then the data scope on
the exposure's asset, so a member sees only the exposures of assets in their
scope and an exposure without an asset (a leaked credential) reaches
unrestricted callers only. The asset join and every subquery of the
monitoring state and the primary marker carry the exposure's tenant. The
monitoring state needs the tenant's unclassified-scans mode, which the handler
resolves from the active-scan gate and binds as `$1` (unknown counts as not
scanned, so nothing is labeled monitored by mistake); the per-row state join
is only added when a filter or sort reads it.

**Primary assets.** A primary asset is one of the organization's root
domains: a domain asset named exactly like the root of a permanent, active
domain scope entry (`example.com` or `*.example.com`) or like a verified
domain (`asset.PrimarySQL`). The list marks it with a star and filters on it
(`primary=true`).

## Monitoring state

One derived state per asset, computed in SQL beside the scope status; nothing is
stored. The first matching rule wins:

| State | Derived from |
|---|---|
| `irrelevant` | attribution `rejected`, or an in-effect `not_ours` exclusion |
| `out_of_scope` | an in-effect `do_not_scan` or `retired` exclusion |
| `inactive` | asset status `inactive` or `archived` |
| `pending_decision` | attribution `needs_review` |
| `unvalidated` | attribution `candidate`, or `discovered` below confidence 90 |
| `not_monitored` | attribution `monitor_only`, or no scope entry covers it (`not_covered`) while the organization does not scan unclassified assets |
| `monitored` | everything else (in scope, internal, or unclassified and scanned) |

An asset without an attribution record counts as confirmed. "Scans unclassified
assets" is the organization's unclassified-scans mode as the active-scan gate
applies it (Strict approval mode and an unreadable setting count as off, so an
unknown answer labels an asset not monitored, never monitored).

API: `GET /assets?monitoring_state=` filters (comma list); with
`?with_triage=true` each row carries `monitoring_state`. The Go form
(`asset.MonitoringStateOf`) and the SQL form are checked against each other on
every rule (`TestAssetMonitoringState_SQLMatchesDomain`). Every subquery is
pinned to the asset's tenant; the list's data scope applies as for every other
asset filter.

### Primary assets

A primary asset is one of the organization's root domains: a domain asset named
exactly like the root of a permanent, active domain scope entry (`example.com`
or `*.example.com`) or like a verified domain (`asset.PrimarySQL`; both
subqueries carry the asset's tenant). `GET /assets?primary=true` keeps primary
assets only.

### Deciding monitoring

The state is derived, so it changes through the decisions it is derived from.
In the inventory (and every Needs attention queue, which uses the same table),
the monitoring state of a row is a menu for a caller holding `assets:write`:
Ours, Watch only, Ours on third-party infrastructure, Not ours, and, once
decided, Undo the decision. Each choice says what it does, and a pick is one
`PUT /assets/{id}/attribution` (the existing typed, audited command; Ours may
ask for re-authentication and adds the asset's exact scope entry). Without
`assets:write` the state is a plain label. Out of scope stays a scope
exclusion (Scoping > Boundaries), not a menu choice.

### Scoping decisions

Assets > Needs attention opens with a "Scoping decisions" group. The
inventory itself draws no queue entry point: the Needs attention tab shows how
many assets wait for a decision (the Decide monitoring total, which includes
the primary assets to validate; nothing at zero), from the same one-row
request the landing's row sends, and Assets pages that do not send that
request show the figure from the cache only:

- **Validate primary assets** (`/assets/attention/validate-primary`): primary
  assets whose state is `pending_decision` or `unvalidated`.
- **Decide monitoring** (`/assets/attention/decide-monitoring`): every asset
  whose state is `pending_decision` or `unvalidated`.

Both are inventory filters (`monitoring_state`, `primary`, every attribution
state, since the inventory's default hides names awaiting review), so a count
is the queue's own total for the reader's data scope, and the queue page is the
inventory table with the monitoring control and the bulk bar.

## Planned

- Producers for `web_interface_exposed` (exposed login and administration
  pages), `mcp_server_exposed` (a fingerprint on open ports) and
  `mail_server_blocklisted` (DNS blocklist lookups of mail server addresses),
  and for public storage buckets and repositories. The types exist so the
  categories and filters are stable.
- DKIM in the email checks.
- `inactive` from 30 days of NXDOMAIN.
