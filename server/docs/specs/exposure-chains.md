# Attack paths: one picture, and what to fix first

- Status: Agreed for R1 to R8 and the server part of R23. The page (R9 to R22, the web part of R23) waits for A1 and A2
- Design: none. How paths are computed: [attack paths](../architecture/attack-paths.md)
- Builds on: [figures and texts that are true](exposure-chains-honest-figures.md), which ships first

## Assumptions, to be confirmed before building starts

- **A1. One menu entry, named "Attack paths".** It replaces the entries Exposure chains and Attack paths. The page lives at
  `/attack-paths`; `/exposure-chains` is removed. If another name is chosen, only R18 and the texts change.
- **A2. The direction is the picture with a ranked list beside it**, as described in R9 to R17 and in "The page". If another
  direction is chosen, the server requirements R1 to R8 stay as they are.

## Problem

A security person opens this page with three questions: how can an attacker get in, what do they reach, and what
do I fix first. Today each target is a separate card with a name and a number. Shared steps are repeated, and there is
no weakness, owner or action. A second page, Attack paths, answers part of the same question.

It is solved when a person can name the first thing to fix, say why, and hand it to someone without leaving the page.

Words used here: a **target** is an asset with an open critical or known exploited finding that the Internet can reach.
A **step** is an asset on the way. A **place to fix** is defined in R3.

## Requirements

Server

- **R1** The response marks each step that every known route to the target passes through. This is computed over the
  whole graph, not only over the routes shown.
- **R2** Each visible step carries its lead finding (id, title, CVE, severity, known exploited), its open finding count
  and its primary owner (type and name, no e-mail address).
- **R3** The response lists the places to fix. A place is a visible, scanned asset with a lead finding. It counts the
  targets that are lost without it: those it is the only known way to, and itself when it is a target. An asset is a place
  when it counts at least two targets, or one when there are three targets or fewer in all, or when it is a known exploited
  target directly on the Internet. Each target counts for one place only, the one worth most. At most 50 places are
  returned.
- **R4** Places are ordered by the sum of the scores of the targets they count, then by name.
- **R5** Counts and places cover every target the reader may see, also when the list of chains is cut at 100.
- **R6** Counts, targets and lead findings use only findings the reader may open.
- **R7** A step outside the reader's data scope stays `{"hidden": true}`. It is never marked under R1 and is never a
  place. The response does not say that two chains share a hidden step.
- **R8** The summary gives what an empty page needs: the number of Internet-facing assets and of assets with an open
  critical or known exploited finding, both in the reader's scope. `has_relationship_data` keeps its meaning.

Page

- **R9** One picture shows the Internet, entry points, steps and targets. A visible step is drawn once. The band to a
  step is wider when more targets lie behind it. Places carry the number they have in the list.
- **R10** Selecting a place or target in the list lights its route. Selecting an asset in the picture opens its detail
  over the page and lights the route. Escape closes the detail and returns focus. Pointing at an item lights it for as
  long as the pointer is there; nothing is dimmed when nothing is selected.
- **R11** Targets directly on the Internet are one compact group. They are shown also when there are no relationships.
- **R12** The detail shows the reasons in words, the finding, the owner, the route step by step, and the actions the
  product already has: Add to task, Assign, Create ticket, Retest now. Add to task is the one main button, Assign stands
  beside it, the others are in a menu. An action the person may not use is not shown.
- **R13** The score appears only in the detail, with its reasons, and says that it is an order and not a probability.
- **R14** The page always says that paths are possible and not proven. It never says that a fix cuts a path; it says "only
  known way to N targets".
- **R15** A list view has the same content as the picture. On a phone the list comes first.
- **R16** Chains with many targets are folded: with more than 14 targets only the selected or first group is open.
  A folded group says how many it holds and can be opened.
- **R17** With no result, the page says which of the three needs is missing (entry points, relationships, serious
  findings) and offers the way to get it. A failed read is an error with Retry, never an empty page.
- **R18** Every route to one target is shown on the same page (`/attack-paths?target=<asset id>`), with a way back to the
  whole picture. There is one menu entry (A1). The page `/exposure-chains` is removed and all links in the product point
  to `/attack-paths`; there is no redirect.
- **R19** An Internet-facing asset that the organization excluded from scanning can start a path. It is drawn as a marked
  first step, is not counted as an entry point, and is never a place. When there are such starts the page says "1 way in is
  not scanned by your rule", also when the number of entry points is 0. The page takes this only from the field the server
  sends and never works it out from other counts.
- **R20** An open row in the list shows the finding, its severity and the owner on one line, the main action and two targets;
  the rest opens with "Show N more". The first place is open when the page opens, and nothing is lit.
- **R21** Search by asset name and the filters "Known exploited" and "Crown jewels" narrow the list, the picture and the list
  view together. A place counts only the targets shown and the page says that a filter is on. Search never matches a
  hidden step.
- **R22** The selection, the filter, the view and the target are in the address, so that a link opens the same thing. The
  search text is not. A selection the reader may not see, or that no longer exists, is ignored without a message.
- **R23** When a step has been fixed (it had a finding that is now closed as fixed, and has no open lead finding), it is marked
  as handled, is no longer a place, and targets whose every known route passes a handled step move to the end of the list
  under their own heading. They are never hidden and stay in every count. A new open finding on the step undoes this.

## Acceptance scenarios

1. **Only way** (R1, R3)
   - Given a gateway with a finding, and three targets behind it, one of which is also reached from another entry point
   - When the chains are read
   - Then the gateway is a place that counts two targets, and it is not marked on the third
   - And when the gateway itself is a target, it counts three
2. **Same answer as removing the asset** (R1)
   - Given random graphs
   - When each asset is removed in turn and the search is repeated
   - Then the targets lost are exactly those for which the asset is marked
3. **A step without a weakness** (R3)
   - Given an asset with no lead finding that is the only way to five targets
   - Then it is marked under R1 and is not a place
4. **Exploited target on the Internet** (R3, R11)
   - Given no relationships and one public asset with a known exploited finding
   - When the page opens
   - Then it is place 1 and is shown in the direct group, not an empty page
5. **More than 100 targets** (R5)
   - Given a place that is the only way to 150 targets
   - Then the response has 100 chains and the place counts 150
6. **Limited data scope** (R5, R7)
   - Given two visible targets reached through the same asset, which the member may not see
   - Then each chain has a hidden step, nothing links the two, the page draws two boxes, and no place or text mentions it
   - And targets outside the member's scope are in no count
7. **Finding the reader may not open** (R6)
   - Given an asset whose only critical finding is one the member may not open
   - Then the asset is not a target for that member and no count includes the finding
   - And a member who may open it sees it
8. **Another organization** (R2)
   - Given organizations A and B with assets of the same name
   - When a member of B reads the chains
   - Then nothing of A is returned
9. **No permission** (R1)
   - Given a person who may read assets but not attack paths
   - Then the endpoint answers 403 and the menu has no entry
10. **Not scanned by rule** (R3, R12)
    - Given a step the organization excluded from scanning
    - Then it stays on the route as "Not scanned by your rule", without a finding count, and is not a place
11. **List lights the picture** (R9, R10)
    - When a person selects a target in the list
    - Then exactly the steps of its route are lit and the others are dimmed
12. **Keyboard only** (R10, R15)
    - When a person tabs into the picture, follows a route with the arrow keys, presses Enter and then Escape
    - Then the detail opens and closes and focus is on the same asset
13. **Hand over** (R12)
    - Given a person who may write remediation tasks but not assign findings
    - When they open a place
    - Then Add to task opens the existing dialog with the lead finding, and Assign is not shown
14. **Missing relationships** (R17)
    - Given entry points and serious internal findings, and no usable relationships
    - Then the page names relationships as the missing part and offers a scan, an import and adding by hand
15. **Link to one target** (R18)
    - When a person opens `?target=` for an asset outside their scope, in another organization, or unknown
    - Then the answer is the same "not found" in all three cases, with a way back to the whole picture
16. **Sizes** (R9, R15, R16)
    - Given 0, 1, 3, 40 and 100 targets with long names, in English and Vietnamese, light and dark
    - Then from 390 to 1920 px nothing is cut without an ellipsis and the page never scrolls sideways

17. **Only way in is not scanned** (R19)
    - Given a target reached only from an Internet-facing asset that is excluded from scanning
    - Then the path is shown with its first step marked, the page says that 1 way in is not scanned, and it does not say
      that 0 entry points lead to the target
18. **The same, outside the reader's data scope** (R7, R19)
    - Given the member may not see that first asset
    - Then the first step is hidden without a mark, and no text or number says that a way in is not scanned

19. **An open row** (R20)
    - Given a place with 14 targets, a long finding title and no owner
    - Then two targets and "Show 12 more" are shown, and severity and "No owner" are on one line at 390 and 1440 px
20. **Filter** (R21)
    - Given a place with 14 targets of which 3 are crown jewels
    - When the person filters by crown jewels
    - Then the place counts 3, the picture draws only those routes, and the page says that a filter is on
21. **Search and hidden steps** (R7, R21)
    - Given a member whose chain has a hidden step named "gate-7"
    - When they search for "gate-7"
    - Then the answer is "No results", the same as for a name that does not exist
22. **Link to a selection** (R22)
    - Given a link that selects an asset outside the reader's scope
    - Then the page opens without a selection and without saying why
23. **A fixed step** (R23)
    - Given a place that is the only known way to five targets, and its finding is closed as fixed
    - When the page is read again
    - Then the step is marked as handled, is not a place, and the five targets are listed last under their own heading
    - And the total number of targets is the same as before
24. **A fixed step gets a new finding** (R23)
    - Then it is a place again and the targets return to it
25. **Closed for another reason** (R23)
    - Given the finding was accepted as a risk or marked a false positive
    - Then the step is not marked as handled
26. **Failed read** (R17)
    - Then an error with Retry is shown, and neither an empty page nor a zero

27. **A second route outside the reader's access** (R1, R7, R14)
    - Given a target with two routes, of which the member sees one completely, and a step with a finding on that one
    - Then the step is not marked and is not a place, for the member and for an administrator
    - And the member's response and page say nothing about another route; the page says "within your access"

## The page

From top to bottom, at 1280 px and wider:

1. Title, one sentence with the figures ("14 entry points lead to 40 targets with serious weaknesses. Every known path to 28 of
   them goes through the 4 numbered places."), and the label "Possible path, not proven".
2. Toolbar: search, filter, Map or List, How to read this.
3. One frame with the list (about 336 px) beside the picture. The list holds the places in order, then "Directly on the
   Internet", then "Other targets". The list stays in view while the picture scrolls.
4. The picture: the Internet as a wall on the left, entry points, steps, targets on the right. A step with no weakness is a small
   point with its name; a place is a box with its number; a target is a one-line box. Targets directly on the Internet are one
   box with small cells. Below it: the legend, the time of the computation and "within your access".

Below 1280 px the picture stands above the list. Below 768 px the list is the page, the detail opens as a sheet from the bottom
with the route from top to bottom, and the picture is one press away and scrolls sideways inside its frame.

The shortest paths form a tree, since each asset has one previous step. This is why lines never cross and why the width of the
bands adds up. Other routes to a target are drawn dotted, only on request (R18). A hidden step is drawn once for each visible step
after it, and several hidden steps in a row are one box.

Keyboard: the picture is one stop. The arrow keys follow the route right and left and move within a column up and down, Enter
opens the detail, Escape clears the selection. A screen reader gets the name, the role and the weakness of each asset, and the list
view as a table with headings.

## Permissions and isolation

- Who may do it: the attack paths read permission, module `attack_surface`, as today. Each action keeps its own permission.
- Data scope: applied before places, counts and the row limit. Finding and owner reads get only visible asset ids.
- Another organization: the organization comes from the signed-in person; unknown and foreign targets answer 404.
- What could be abused, and what stops it:
  - Learning about a hidden asset by comparing chains, places or counts: R5 to R7, tests 6 and 7.
  - Learning that another route exists. R1 looks at the whole graph, so a member who sees one route can infer from an unmarked
    step on it that there is a second one, outside their access. **Decision: accepted.** Marking the step would tell them that
    it is the only way, which is false, and they would fix the wrong thing. The response adds nothing else: not how many
    routes there are, nor where. The page says "within your access" and never mentions a second route to a member who cannot
    see it (scenario 27).
  - Mixing one reader's view into the shared cache: the cache holds the organization's graph result only; findings, owners,
    places and counts are added on the reader's copy.
  - Expensive reads: the existing limiter for heavy reads and one computation per organization at a time.
  - Finding titles and names from outside: shown as text, never as markup.
  - A crafted link: selection, filter and target come from the address and are only looked up in what the reader already got.
- Audit: none for reading, as today. Actions keep their own events.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: 50,000 assets and 100,000 to 300,000 relationships. One extra linear-size pass, kept in the existing 5 minute cache.
  It adds about 25 to 35 ms per computation (measured in slice 1). The finding and owner reads are two queries limited to the assets shown. Slices 1
  and 2 publish measured numbers with `EXPLAIN (ANALYZE, BUFFERS)`, slice 2 both for an administrator and for a member with
  a narrow data scope, where filtering costs most.
- Drawing: at most about 60 elements at rest for 100 targets; redraw under 50 ms on a laptop, measured in slice 3.

## Interface

- `GET /api/v1/attack-surface/exposure-chains`, only new fields: `hops[].required`, `steps` (by asset id), `places`
  (`asset_id`, `name`, `asset_type`, `is_target`, `targets` with itself included, `score`). When there is no chain, also
  `summary.internet_facing_assets` and `summary.assets_with_serious_findings`; with slice 6
  `steps[].handled`.
  `hops[].not_scanned` and `summary.entry_points_not_scanned` come with the change that keeps such assets on a path.
- `GET /api/v1/attack-surface/attack-paths/{id}` stays and feeds `?target=`.
- An older server does not send the new fields. The page then shows the list and the picture without places, and says nothing
  false.
- Wording: "Fix first", "Only known way to 14 targets", "Directly on the Internet", "No weakness found on this step yet",
  "Outside your access", "Possible path, not proven".
- Shared components: the flow canvas (new compact node and band edge), graph toolbar, detail sheet, `DataTable`, `EmptyState`.
- Nothing blocks people, and there is no new setting.

## Pull requests

Each can be merged alone. Slices 1 and 3 change nothing a person sees. Slice 4 replaces the content of today's page in its
place; slice 5 moves it to its final address and name.

| # | Content | Requirements | Scenarios |
|---|---|---|---|
| 1 | Server: required steps, benchmark, comparison with removing each asset | R1 | 1, 2, 27 |
| 2 | Server: lead finding, owner, places, counts, summary | R2 to R8 | 3 to 10, 18 |
| 3 | Web: tree layout, compact node and band edge in the flow kit, with drawing time | R9, R16 | 16 |
| 4 | Web: the page with list, picture, detail, list view, empty and error states | R9 to R17, R19 to R22 | 4, 6, 11 to 14, 16, 17, 19 to 22, 26 |
| 5 | Web: every route to one target on this page; one menu entry; the other page and its links removed; docs | R18 | 15 |
| 6 | Server and web: handled steps | R23 | 23 to 25 |

Ready to start when A1 and A2 are answered. Slices 1 and 2 depend on neither.

## Out of scope

- Proving a path, and changing the score formula.
- Crown jewels that can be reached but have no serious finding.
- Zooming and moving nodes, and exporting the picture.

## Open questions

| Question | Answer |
|---|---|
| 1. When a step has been fixed the assets are still connected. Mark the step as handled and list its paths last? | Yes, never hide them, as the last slice (R23) |
| 2. Which name stays in the menu? | Assumed "Attack paths" (A1), to be confirmed |
| 3. May a public asset that is excluded from scanning start a path? | Yes, as a marked step (R19) |
| 4. Is the picture with a list beside it the direction? | Assumed yes (A2), to be confirmed |

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/app/attack/required_steps_test.go`: scenarios 1, 2, 27 and benchmarks at 50,000 assets |
| R2 to R8 | `internal/app/attack` and a database test of the route: scenarios 3 to 10 |
| R9, R16 | `web/src/components/flow`: layout and folding |
| R10 to R17, R20 to R22 | page tests and one browser test: scenarios 4, 6, 11 to 14, 16, 19 to 22, 26 |
| R19 | route database test and page test, scenarios 17 and 18 |
| R18 | page test, scenario 15, and a guard that no link to the old page is left |
| R23 | database test of the route and page test, scenarios 23 to 25 |
