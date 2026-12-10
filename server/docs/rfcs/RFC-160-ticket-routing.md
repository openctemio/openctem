# RFC-160: Ticket routing across trackers

| | |
|---|---|
| Status | Accepted (2026-11-30). The organization route table (model, storage, evaluator, editor API, a finding's route and its test, use on every finding create path, destination checks on save) is shipped; automatic creation per route, sync of existing findings, periodic destination health, task and epic routes, grouping and the console editor are planned |
| Scope | server (ticketing), web (Settings, Integrations, Ticketing) |
| Architecture | [ticket-routing.md](../architecture/ticket-routing.md) |
| Related | RFC-006 (ticketing provider and mapping), RFC-097 (ticket field mapping), [ticket create policy](../architecture/ticket-create-policy.md) |

## 1. Problem

An organization usually has more than one place where security work is tracked:
the development teams' projects for code findings, an operations project for
the external attack surface, a platform project for cloud and infrastructure as
code, a restricted project for payment-card scope, a planning project for
remediation tasks and campaigns, and sometimes a second tracker site for a
subsidiary or a managed customer.

Before this RFC the destination was chosen per integration:

- the "default" integration was the first connected Jira integration; nothing
  in the console named it;
- each integration had ordered `config.ticketing.routing` rules (severity, tag,
  asset scope and criticality), edited as comma-separated text, with no preview
  and no check that the project exists;
- the `asset_group` condition was parsed but never filled, so a rule using it
  never matched and the finding went to the default project;
- a workflow's `create_ticket` could not name an integration, so automatic
  creates always used the default site;
- nothing could say "these findings must only ever go to this project" or
  "never file these automatically".

## 2. Decision

One ordered **route table per organization**, across all of its ticketing
integrations. A route is:

- **conditions**: severity, priority class, KEV, finding source, finding type,
  tool, CWE, tag; asset scope, criticality, type, the asset itself, its asset
  groups and the teams that own it. Values within a field are OR'd, fields
  AND'd, an empty field matches anything;
- **destination**: integration (site), project, optional issue type (by name
  and, when chosen from the project's own list, by id: a team-managed project
  has its own ids);
- **mode**: `suggest` (the destination of any create that names none) or
  `never` (never sent automatically; a person must choose the destination);
- **restrict**: a matching finding may only go to this destination;
- kind (`finding` now; `task` and `epic` planned) and enabled.

The first enabled route of the kind whose conditions all hold wins. A route
with no conditions is the "otherwise" row.

### 2.1 Resolution of a finding create

1. The organization never saved a table: the integration's own
   `config.ticketing` routing and default project apply exactly as before.
2. Otherwise the first matching route decides:
   - `never`: an automatic create is refused; a person's create is refused
     unless it names a project;
   - a route whose integration was deleted refuses (never a fallback to the
     next route or the default);
   - `restrict` refuses a request naming another integration or project;
   - a request naming neither integration nor project (or only the route's
     own project) gets the route's integration, project and issue type; one naming the route's integration
     without a project gets its project; anything else keeps what it named.
3. No route matched: the default integration's default project (the
   integration's own routing no longer applies once a table is saved).

The policy gate resolves the route **before** it picks the policy, the daily
cap, the hold and the per-finding lock, so they are those of the integration the
issue goes to.

### 2.2 Migration

No rows are converted at upgrade. Until an organization saves its table, the
per-integration routing applies unchanged, and the editor shows those rules as
the starting table (`imported: true`), the default integration's first. Saving
it makes it the organization's. This keeps behaviour identical (an
organization with two sites keeps "the second site's rules apply only when it
is named") until a person reviews the table. A rule that used `asset_group`
comes in disabled: it never matched before.

### 2.3 Security

- Tenant: every table and fact query carries the tenant; a route's integration
  is a composite foreign key `(tenant_id, integration_id)`, so a route can
  never name another tenant's integration; save also checks provider and
  connection.
- Fail closed: an unreadable table, unreadable asset facts, or a deleted
  destination refuses the create; nothing falls through to another destination.
  `ON DELETE SET NULL (integration_id)` keeps the route.
- Egress: the outbound gate runs before routing and on every create; routing
  can never widen it.
- Authorization: reading the table needs `integrations:read`, replacing it
  `integrations:manage`; a finding's route needs `findings:read` and its data
  scope; testing draft routes on a finding also needs `integrations:manage`.
- Audit: `ticket_routes.updated` with the whole table before and after.
- Concurrency: a save names the revision it was edited from; 409 otherwise.
- Destinations are checked against the tracker with the integration's own
  credentials on save: the project exists and is visible, the issue type (the
  route's, else the integration's for that project) exists in that project
  and is not a sub-task type, and every required field without a default is
  filled by the built-in create or a published finding mapping profile
  (RFC-097). An unreachable tracker refuses the save.

## 3. Planned

| Step | What |
|---|---|
| Automatic creation | Mode `auto`: a finding that matches is filed without a workflow, through the integration's create policy, daily cap, holds and the release job; workflows keep working. A route can be set to `auto` only while its destination passes the checks |
| Sync existing findings | "Sync to Jira now" per route or for all routes: a dry run first (per destination: would create, already linked, below the policy, refused by the outbound gate or the route, a sample), then a background job (`ticket_sync_runs`, progress created / skipped / held / failed with code, cancellable, resumable from its cursor) through the same per-finding lock, marker lookup, policy, egress gate and daily cap or a one-off budget the administrator sets, paced toward the tracker. One audit row per run plus the per-create rows. The findings list gains "Create issues for these N" over the same job and dry run, needing the create permission and re-checking each finding's data scope. Tasks and epics follow when their kinds exist. A database test proves a run racing the workflow path never files a second issue |
| Destination health | A periodic re-check of every enabled route's destination (project, issue type, required fields, and the status-sync targets of the type's workflow); a broken route is marked and shown, and automatic creates through it are held with `invalid_destination` (released when the check passes again), never dropped |
| Status targets | On save, the outbound status names of the type's mapping profile (or the integration's map) must exist in the type's workflow |
| Task and epic routes | Kinds `task` and `epic` choose the planning project of remediation task issues and campaign epics |
| Console editor | Settings, Integrations, Ticketing: one table, drag to reorder, pickers for every condition, per destination an issue type picker over that project's own types, the type's required fields with which the mapping profile fills and which are missing, per-route check errors, a live preview ("N open findings would go to SITE/PROJECT") and "test a finding" (the API exists) |
| Grouping | One issue per finding (today) or one per asset and rule |
| Preview counts | Per-route counts of open findings, first match, from one SQL `CASE` over the same conditions, with a database test that SQL and Go agree |
| GitHub destinations | A route to a GitHub repository |

## 4. Alternatives

- **Keep per-integration routing and add a site picker.** Rejected: the order
  across sites is the point; two tables cannot express "PCI first, wherever it
  is, then the teams".
- **Convert the integration rules at upgrade.** Rejected: with two sites it
  changes which rules apply to creates that name no integration. Converting on
  the first save keeps behaviour until a person reviews it.
- **Routes as one JSON document.** Rejected: rows give the integration a
  foreign key, so a deleted or foreign integration is caught by the database.

## Implementation

| PR | What |
|---|---|
| (this) | `ticketroute` domain, `ticket_routes` and `ticket_route_sets`, repository, route service, API, routing on every finding create path |
