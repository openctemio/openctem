# Findings work views

## Informational findings

Informational findings are stored with severity `info` or `none` (a CVSS 0.0
score, and the scanner templates that only detect a technology, a WAF or an
exposed API description). They carry no remediation obligation: no SLA by
default, priority P3 and no risk-score weight (`vulnerability.IsInformational`).
They stay visible and filterable everywhere; this page describes where they are
left out by default and how a severity filter treats the two stored values.

## One Informational bucket

`info` and `none` are one reporting bucket (`vulnerability.SeverityBucket`):

- Every by-severity count folds `none` into `info`.
- A severity filter that names `info` also matches `none`, on every path:
  - the list query contract: the `severity` field's `EnumExpand` in
    `vulnerability.FindingFields`, so `GET /findings`, `/findings/stats`,
    `/findings/groups`, `/findings/export`, the quick views, bulk actions by
    filter, saved views and the query language all match both;
  - the older `FindingFilter` paths (`ListFindings`, used by MCP tools, and the
    grouped view's legacy filter) and the vulnerability catalog filter, through
    `vulnerability.ExpandSeverityFilter`;
  - ticket creation policies already allowed `none` with `info`
    (`ticketpolicy.Policy.AllowedSeverities`).
- `informational=true|false` is the boolean form of the same bucket in the
  list query contract (`findings.severity IN ('info', 'none')`).

## Work views

The work views are the quick views a person works from: Active, My queue,
SLA breached, My Work's My team and Due soon (`my_team`, `my_due_soon`), and
the three views by whose turn it is (below). They leave informational findings out by default: their `params`
carry `informational=false`. Needs triage always does, whatever the
preference: an informational finding has no SLA and is P3, so it never waits
for triage. All findings, Closed, Pending approval, Accepted expiring, an
explicit `severity=info` and any API call that does not send `informational`
are unchanged.

Actionable (`actionable`: `state=open&priority_class=P0,P1`) and Known
exploited (`known_exploited`: `state=open&is_in_kev=true`), the two Findings
board tabs, carry no informational filter either way: an informational
finding is P3, so it is never in Actionable, and a finding on the known
exploited list is shown whatever its severity, because the listing is the
fact that matters.

A view's count and its list compile the same params in the same caller scope
(`CountQuickViews`), so the Triage count and the sidebar counts always equal
the list totals.

Who decides, first match wins:

1. The member's own preference, `findings_informational` in
   `PUT /api/v1/users/me/preferences` (`include`, `exclude`, or `default` to
   follow the organization). Stored in `users.preferences`.
2. The organization's default, `include_informational` in
   `GET/PATCH /api/v1/organization/settings/finding-views` (owner or
   administrator with `settings:read` / `settings:write`; the organization comes
   from the token; audited as a settings change; settings section
   `finding_views`).
3. Otherwise informational findings are left out.

`GET /findings/quick-views` returns the resolved choice as
`include_informational`, and each view that leaves informational findings out
carries `informational_hidden`: how many it leaves out (the same params with
`informational=true`, counted in the same statement). A failed read of the organization default falls back
to leaving them out (it shapes a view, never access) and is logged.

## Work views by whose turn it is

An open finding waits for one party (`vulnerability.FindingTurn`, filter
`turn`). Three quick views count that split, beside Active:

| View | `params` | The finding |
|---|---|---|
| `waiting_check` | `state=open&turn=check` | somebody has to decide whether it is real, or whether the reported fix holds |
| `waiting_fix` | `state=open&turn=fix` | it is real and has to be fixed |
| `being_retested` | `state=open&turn=platform` | a retest of the reported fix is running |

The fourth turn, `approver` (a status request waits for a decision), has no
view of its own: `check + fix + approver + platform` is Active, each finding
once. Turn leaves out findings whose asset is out of scope, as the list does.

## Capped counts

`GET /findings/quick-views?count=capped` stops each count at 10,000
(`vulnerability.FindingCountCap`), the same limit as
[the list's total](../specs/findings-list-count.md). A view with more
findings answers `count: 10000` and `capped: true`; one with exactly 10,000 has
no `capped`. `informational_hidden` stops at the same limit and says so with
`informational_hidden_capped: true`. Without the parameter every count is exact.
Any other value is 400 `INVALID_FILTER`.

`views=` names the views to count: ask only for those the screen shows, because
each one adds to the cost of the request. A statement has at most 24 count
columns (`maxFindingFacets`); a new view raises both or neither.

## How the counts are read

A request counts its views in up to three statements, each with the list's
timeout:

| Statement | Views | Starts from |
|---|---|---|
| about the caller | `my_queue`, `my_due_soon`, `my_accepted_expiring` | the ids of the caller's findings, when they are few |
| about their team | `my_team` | the ids of the team's findings, when they are few |
| the rest | every other view | the organization's findings the caller sees |

Before each of the first two, one short read counts the findings related to the
caller through the indexes on the assignee, the asset's owners and the
finding's groups (`vulnerability.RelatedFindingIDsSQL`), stopping after 10,001.
With up to 10,000 the statement reads those findings by id, then applies the
same `related_to` condition and visibility rules as the list; a person with
nothing assigned costs a few empty index reads, however many findings the
organization has. With more, reading by id would pay for every id in every
count, so the statement is run as the rest is, where each count stops after the
first matches. No index was added for this.

The `turn` filter leaves PostgreSQL an index to choose, on the list as in the
counts: each turn is one condition that names its statuses, and the findings
being retested, which are few, are read by the ids of the running retests.

Ask for the views a screen shows apart from the list, and the figures of its
title row apart from the other views: a slow or timed-out count then never
delays the list. A count that runs out of time answers the views without
`count`, never with 0, and a request the caller abandons gives its database
connection back at once.

### Why the prepared dashboard figures are not used

The [dashboard facts](dashboards.md#fact-layer) are not read by any quick
view. None of them holds a view's number under the view's definition:

| Views | Why the facts do not hold it |
|---|---|
| `active`, `sla_breached`, `actionable`, `known_exploited` | the facts have no practice, so they cannot leave compliance checks out as the list's default view does |
| `my_queue`, `my_team`, `my_due_soon`, `my_accepted_expiring` | not kept per assignee, owner or group |
| `waiting_check`, `waiting_fix`, `being_retested` | not kept by waiting status request or running retest |
| `needs_triage`, `pending_approval`, `accepted_expiring`, `closed` | the facts keep no status, request or acceptance date, and their lenses group statuses differently |

The facts are also brought up to date after a change, so even a matching
dimension could differ from the list for a short while.

## Speed

The conditions, at 1 and at 5 million findings in one organization:

| Request | 1 million | 5 million |
|---|---|---|
| `sla_breached`, `waiting_check`, `waiting_fix`, `being_retested` | 1 s | 3 s |
| the other nine views | 3 s | 3 s |

Measured through the application's own connection settings (JIT off), on a
shared 24-core machine with a load average of 18 to 47, four requests per cell.
"Restart" is the first request after the database was restarted (nothing
cached); "after" is the slowest of the later ones that read from a filled cache.
The owner sees everything; the member sees 5 % of the assets and has about
275,000 findings of their own at 5 million; the third person has about 9,900.

1 million findings (database 1.4 GB):

| Caller and views | Restart | After |
|---|---|---|
| owner, the four | 0.64 s | 0.39 s |
| owner, the nine | 0.76 s | 0.24 s |
| member, the four | 0.24 s | 0.16 s |
| member, the nine | 0.31 s | 0.23 s |
| third person, the four | 0.16 s | 0.13 s |
| third person, the nine | 0.36 s | 0.31 s |

5 million findings (database 6.8 GB):

| Caller and views | Restart | After |
|---|---|---|
| owner, the four | 1.0 s | 0.40 s |
| owner, the nine | 5.0 s, figures left out | 2.7 s, then 0.29 s |
| member, the four | 5.0 s, figures left out | 1.9 s |
| member, the nine | 3.1 s | 1.4 s |
| third person, the four | 0.13 s | 0.09 s |
| third person, the nine | 0.45 s | 0.26 s |

At 1 million every cell meets its condition. At 5 million every cell meets it
once the data is cached. Right after a restart it does not: two requests reach
the 5 s statement limit and answer the views without those figures, and one
takes 3.1 s.

## Console

The findings page never hides silently: while the open list leaves
informational findings out, the filter bar shows "Informational hidden (N)"
with a Show action. N comes from the quick view's `informational_hidden` when
the list is exactly that view, else from one count request with the list's
filter and `informational=true`. Show applies to the current view only and offers to save
the choice as the member's preference. The "Hide informational" switch in the
filter panel reflects the same state. A list that shows informational findings
says how many of its rows they are: "30 findings, including 20 informational".
`informational=only` in the address lists informational findings alone.

The dashboard, Reports and Program health show one "Open findings" card: the
work, "Plus N informational", how many of the work were not seen lately and how
many findings are held for a check. A line with zero is left out. Each number
links to the list with that total. For 30 days after the change the card says
that informational findings are now counted apart, until dismissed. The trend on
Program health draws the work, can add informational findings as a second line,
and says how many earlier days are not drawn because their count was never split.

A dashboard figure counted from the dashboard facts (the KPI strip, the
CTEM loop, the exposure flow) counts the work: informational findings are left
out, unless the figure is filtered or grouped by severity. Its link to the
findings list carries `informational=false`, or `informational=true` for a
figure grouped by severity, so the list total equals the figure; a link that
names a severity carries no `informational`, because the severity already
decides. The "Within SLA" tile opens the findings within their SLA
(`sla_status=on_track,warning`), the list its percentage counts.

The dashboard shows nothing else of the executive summary, so its card reads
`?only=open`. The server counts only the block, shares a running count between
readers of one organization with one scope and keeps the answer for 60 s. The
list is counted on every read, so the card can be up to a minute behind it.

## Security

The preference and the default only add `informational=false` to a compiled
filter: the tenant, the caller's data scope and the pentest membership rule
are applied as on every list read, so no choice widens what a caller sees. The
organization default is read and written only by owners and administrators
of that organization, under the token's tenant; a member's preference changes
only their own views.
