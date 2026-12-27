# Emerging threats: one count, how fresh, how sure

- Status: Building
- Design: [RFC-117](../rfcs/RFC-117-emerging-threat-alerts.md)

## Problem

When a new vulnerability is in the news, a security team asks three questions:
are we affected, where, and since when do we know. The page lists every open
threat in one queue, so "affected" and "we cannot tell" look alike, closed
threats hide behind a filter, and an empty page reads as good news even when
alerts are off or have stopped. It is solved when each question has its answer
on the first screen, and every number opens a list of the same length.

## Requirements

Slice 1, the page and its count:

- **R1.** One rule decides what a viewer sees. An open threat is *Affects you*
  when at least one host in the viewer's scope is confirmed or likely affected,
  and *Can't tell* when hosts in scope run the product but no version is known.
  A threat is in exactly one of the two. Its match, urgency, score, product and
  counts are computed from the hosts in that scope, with the organization's own
  thresholds. When the whole threat is in scope they are the organization's.
- **R2.** The page has one row of tabs: Affects you (default), Can't tell,
  Closed. Each tab shows its count. Slice 5 adds Watching.
- **R3.** Every figure equals the list it opens for the same viewer: tab counts,
  the tiles above the list, and each row of the dashboard widget.
- **R4.** Every row says since when we know: the date the threat was first found
  to touch the organization. A closed row says when and why it closed.
- **R5.** Old links (`state`, `level`, `tier`) keep opening the right tab.

Slice 2, fresh or not:

- **R6.** The page says when alerts are switched off, and when alert planning has
  not completed for 15 minutes, with the time of the last completed pass.
- **R7.** The empty page says "Nothing affects you" only when alerts are on,
  planning runs and the vulnerability data is current. Otherwise it says what is
  wrong. With filters on, it says that nothing matches the filters.

Slice 3, messages:

- **R8.** A digest is sent while vulnerability data is out of date, also when it
  has nothing else to say, and names the date of the data.
- **R9.** The weekly mail does not depend on a daily digest being due.
- **R10.** A person with a limited scope is told only what is urgent within that
  scope, with the counts of that scope. Mail and console notices follow the same
  rule as the page.

Slice 4, a burst of alerts:

- **R11.** When one hour opens more urgent alerts across the installation than
  the limit (200, or three times the usual count when that is higher), urgent
  messages wait. The list still shows every threat. Platform administrators are
  told once. The messages leave as one bundle per organization when an
  administrator releases them, or after two hours, and say how many alerts they
  cover.

Slice 5, exploit evidence and Watching:

- **R12.** The platform reads the signed list of public exploit evidence. A
  stream that fails a check is refused whole and the copy held stays.
- **R13.** Reviewed evidence counts in the score. Unreviewed evidence is shown as
  "Unverified, do not run", is never a link the page opens, and never counts.
- **R14.** The first import raises no alert.
- **R15.** Watching lists exploited or new vulnerabilities in a product the
  viewer's assets run, when no known version is affected.

## Acceptance scenarios

1. **Affected and not sure are apart** (R1, R2)
   - Given one threat with a confirmed host, one with only a likely host, one
     with only a host of unknown version, and one resolved
   - When an administrator opens the page
   - Then Affects you is 2, Can't tell is 1, Closed is 1, and each tab lists them
2. **A mixed threat is affected** (R1)
   - Given a threat with one confirmed and three possible hosts
   - Then it is in Affects you only
3. **Scope decides the tab** (R1, R3)
   - Given a threat whose confirmed host is outside a member's scope and whose
     host of unknown version is inside it
   - Then the member finds it in Can't tell, an administrator in Affects you
   - And the urgency and score the member sees are those the visible host alone
     gives, with nothing that says the organization's are higher
4. **No host in scope** (R1)
   - Then the threat is in no tab and no count of that member
5. **Another organization** (R1)
   - Then its threats are in no tab, count or list
6. **Tiles follow the tab** (R3)
   - Given an urgent threat in each open tab
   - Then the Act now tile is 1 in each, and opens a list of 1
7. **The dashboard agrees** (R3)
   - Then each widget row opens a list with as many rows as its figure
8. **Closed says why** (R4)
   - Then a closed row shows its reason and closing date, newest first
9. **Contradicting filters are refused** (R2)
   - When the API is asked for the Closed tab with an open state
   - Then it answers 400
10. **Old links** (R5)
    - When `?state=resolved` or `?tier=possible` is opened
    - Then Closed or Can't tell is shown
11. **Alerts off** (R6, R7)
    - Then the page says so, and offers the settings to who may change them
12. **Planning stopped** (R6)
    - Given the last completed pass was 20 minutes ago
    - Then the page says so with that time
13. **Quiet and healthy** (R7)
    - Then the page says "Nothing affects you" with the date of the data
14. **Stale data, empty digest** (R8)
    - Then one digest a day says from when the data is
15. **Burst** (R11)
    - Given 201 new urgent alerts in an hour
    - Then no urgent message leaves, administrators get one, and all leave after
      two hours
16. **Tampered evidence** (R12)
    - Given a line with an unknown source or a link that its reference does not give
    - Then the whole stream is refused and nothing changes
17. **Unreviewed evidence** (R13)
    - Then the score is the same with and without it

## Permissions and isolation

- Who may read: as today, `findings:vulnerabilities:read` and the threat
  intelligence module. Triage needs the triage permission.
- Data scope: everything derived from hosts (counts, tab, product, match,
  urgency, score and its parts, advice) comes from hosts in scope only.
- Another organization: never counted or listed; one of its threats answers 404.
- Abuse: text and links from feeds are plain text. The platform never fetches a
  link from a feed. A bad release is bounded by R11 and the hourly cap.
- Audit: unchanged for triage; releasing held messages is recorded.

## Data

- Migration: none in slices 1 to 3. Slice 4 and slice 5 add tables that hold no
  organization data.
- Existing data: unchanged.
- Size: 20,000 threats and 200,000 affected assets in one organization; the plan
  and time of each new query are in its pull request.

## Interface

- Tabs: Affects you, Can't tell, Closed (later Watching).
- API: `GET /emerging-threats?view=affected|unsure|closed`. Without `view` the
  list answers as before. `summary` adds `affected`, `unsure` and `closed`; its
  other counts are those of the view asked for.
- Column "Known since".

## Out of scope

- A check started from a threat and linked back to it.
- Which assets are out of scope: the shared rule for that decides, not this page.
- Collecting data: that is the feed's work.

## Open questions

| Question | Answer |
|---|---|
| Is urgency recomputed for a person with a limited scope? | Yes. |
| Is the list fast enough for a person with a limited scope? | For now. With 20,000 threats and 205,000 affected assets it takes 2.3 s, for an owner 0.4 s. See below. |

Open: what would make that list faster, by measured share of its main statement
(2.6 s with timing on).

- About 1.1 s goes into grouping the affected assets by threat and counting
  distinct hosts. The sort before it spills to disk (7 MB): more `work_mem` for
  this read, or an index that delivers the assets of an organization in threat
  order, would remove it.
- About 0.5 s goes into counting every asset of each threat, twice, to know
  whether some are outside the scope. The planner could store that number on
  the alert.
- Closed threats are computed like open ones, although nobody ranks them by
  urgency. Computing it for open threats only would save up to half of the
  remaining work when half of the threats are closed.

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | `TestEmergingThreatViews_DB` (scenarios 1 to 6, 8), `TestEmergingThreatUrgencyInScope_DB` (scenario 3) |
| R2 | `TestEmergingThreatViewParams` (scenario 9) |
| R3 | `TestDashboardIntelWidget_ScopeAndParity_DB` (scenario 7) |
| R2, R4, R5 | `emerging-threats/__tests__/list.test.tsx`, `url-filters.test.ts` |
