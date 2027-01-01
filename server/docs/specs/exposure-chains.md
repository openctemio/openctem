# Attack paths: one list, and what to fix first

- Status: Building. R1 has shipped, R24 to R32 come with the list. R2 to R8 and R33 are next
- Design: none. How paths are computed: [attack paths](../architecture/attack-paths.md)
- Builds on: [figures and texts that are true](exposure-chains-honest-figures.md), which ships first

## Decisions

- **One menu entry, named "Attack paths"**, at `/attack-paths`. It replaces the entries Exposure chains and Attack paths.
- **The first page is a list of assets**, not a picture with a list beside it. Many organizations have few paths, and a
  picture of one path says less than one row. The graph stays as the view of one asset.
- **Old addresses keep working.** `/exposure-chains` redirects to the list.

These decisions replace requirements R9, R10, R11, R15, R16, R18, R20 and R21, which described the picture. They are
withdrawn and their numbers are not used again.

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
  A finding makes a target, or enables a step, only when it is not branch-only, not held for a
  new check and not out of scope; an archived or inactive asset is not part of a path
  (`internal/infra/postgres/attack_path_data_db_test.go`).
- **R7** A step outside the reader's data scope stays `{"hidden": true}`. It is never marked under R1 and is never a
  place. The response does not say that two chains share a hidden step.
- **R8** The summary gives what an empty page needs: the number of Internet-facing assets and of assets with an open
  critical or known exploited finding, both in the reader's scope. `has_relationship_data` keeps its meaning.

Page

- **R9** Withdrawn, see Decisions.
- **R10** Withdrawn, see Decisions.
- **R11** Withdrawn, see Decisions.
- **R12** The detail shows the reasons in words, the finding, the owner, the route step by step, and the actions the
  product already has: Add to task, Assign, Create ticket, Retest now. Add to task is the one main button, Assign stands
  beside it, the others are in a menu. An action the person may not use is not shown.
- **R13** The score appears only in the detail, with its reasons, and says that it is an order and not a probability.
- **R14** The page always says that paths are possible and not proven. It never says that a fix cuts a path; it says "only
  known way to N targets".
- **R15** Withdrawn, see Decisions.
- **R16** Withdrawn, see Decisions.
- **R17** With no result, the page says which of the three needs is missing (entry points, relationships, serious
  findings) and offers the way to get it. A failed read is an error with Retry, never an empty page.
- **R18** Withdrawn, see Decisions.
- **R19** An Internet-facing asset that the organization excluded from scanning can start a path. It is drawn as a marked
  first step, is not counted as an entry point, and is never a place. When there are such starts the page says "1 way in is
  not scanned by your rule", also when the number of entry points is 0. The page takes this only from the field the server
  sends and never works it out from other counts.
- **R20** Withdrawn, see Decisions.
- **R21** Withdrawn, see Decisions.
- **R22** The search, the filter and the asset are in the address, so that a link opens the same thing. An unknown filter is
  ignored without a message.
- **R23** When a step has been fixed (it had a finding that is now closed as fixed, and has no open lead finding), it is marked
  as handled, is no longer a place, and targets whose every known route passes a handled step move to the end of the list
  under their own heading. They are never hidden and stay in every count. A new open finding on the step undoes this.

The list

- **R24** `/attack-paths` lists the assets in the order of the API, with three columns: the asset, the possible path to it and its
  findings. The path names the steps before the asset, never the asset again. No score is shown.
- **R25** An asset without a step before it reads "Directly on the internet". More than three steps fold to the first, the number
  between, and the last. A step outside the reader's data scope reads "Outside your access", without a link.
- **R26** Known exploited and critical findings are counted once each per row, and the word KEV is explained on the page.
- **R27** From six assets on, or when the address carries a search or a filter, the page offers a search (the asset and every visible
  step) and one filter: known exploited, crown jewels, directly on the internet. Search never matches a hidden step.
- **R28** When the API returns fewer assets than there are, the page says how many of how many are listed, and that the
  search covers those.
- **R29** A click on a row opens the detail over the page: the finding most likely to let an attacker in, the path step by step
  with the steps every known path uses, and the asset. Escape closes it and focus returns to the row. The name is a link to
  every path to that asset (`?target=`), from where there is a way back to the list.
- **R30** "Create task" is offered only with the right to write remediation tasks and the module on. What leads to findings is shown
  only to a person who may read findings.
- **R31** The list needs `attack_surface:paths:read` and nothing else. Without it the page says that there is no access. "Nothing"
  is said only after a read that succeeded; a failed read offers Retry.
- **R32** `/exposure-chains` redirects to `/attack-paths` with its query. Pinned pages and the command palette find the page under
  its former name.
- **R33** (next) The list shows the finding to fix first and the owner of each asset, once the response carries them (R2).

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
4. **Exploited target on the Internet** (R3, R25)
   - Given no relationships and one public asset with a known exploited finding
   - When the page opens
   - Then it is place 1 and is listed as directly on the internet, not an empty page
5. **More than 100 targets** (R5)
   - Given a place that is the only way to 150 targets
   - Then the response has 100 chains and the place counts 150
6. **Limited data scope** (R5, R7)
   - Given two visible targets reached through the same asset, which the member may not see
   - Then each chain has a hidden step, nothing links the two, and no place or text mentions it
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
11. Withdrawn with the picture.
12. Withdrawn with the picture.
13. **Hand over** (R12)
    - Given a person who may write remediation tasks but not assign findings
    - When they open a place
    - Then Add to task opens the existing dialog with the lead finding, and Assign is not shown
14. **Missing relationships** (R17)
    - Given entry points and serious internal findings, and no usable relationships
    - Then the page names relationships as the missing part and offers a scan, an import and adding by hand
15. **Link to one target** (R29)
    - When a person opens `?target=` for an asset outside their scope, in another organization, or unknown
    - Then the answer is the same "not found" in all three cases, with a way back to the list
16. Withdrawn with the picture.

17. **Only way in is not scanned** (R19)
    - Given a target reached only from an Internet-facing asset that is excluded from scanning
    - Then the path is shown with its first step marked, the page says that 1 way in is not scanned, and it does not say
      that 0 entry points lead to the target
18. **The same, outside the reader's data scope** (R7, R19)
    - Given the member may not see that first asset
    - Then the first step is hidden without a mark, and no text or number says that a way in is not scanned

19. Withdrawn with the picture.
20. Withdrawn with the picture.
21. Withdrawn with the picture.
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
28. **One step or none** (R24, R25)
    - Given an asset on the internet, and one behind two others
    - Then the first reads "Directly on the internet", the second names the two others and not itself, and no score is shown
29. **Few and many assets** (R27, R28)
    - Given five assets, then there is no search; given six, then there is one, with "6 assets, most urgent first"
    - Given a link with a search and five assets, then the search field is there with its text
    - Given 100 of 240 assets, then the page says "Showing the first 100 of 240"
30. **Rights** (R30, R31)
    - Given a person with only `attack_surface:paths:read`, then the list is read and shown, without links to findings
    - Given a person without it, then the page says there is no access and reads nothing
31. **Unfinished or failed read** (R31)
    - Then the page never says that nothing is reachable; a failed read offers Retry
32. **Detail** (R29, R30)
    - When a person clicks a row, then the detail opens; Escape closes it and focus is on the row's name
    - When they hold Ctrl, the link opens in a new tab instead
    - Then only the steps that every known path uses are marked, and "Create task" needs the right to write tasks
33. **Old address** (R32)
    - When a person opens `/exposure-chains`, or a pinned entry with that address, then the list opens
34. **Sizes** (R24)
    - Then at 390 px, in English and Vietnamese, the page never scrolls sideways

## The page

The title with one sentence, the toolbar when R27 asks for it, and the list. With no asset the list gives way to one short
message: "Nothing urgent reachable from the internet" when relationships are known, "No relationships yet" when none are.
Without relationships but with assets directly on the internet, one line says that longer paths need relationships.

On a phone each row is a card and the detail opens as a sheet from the bottom.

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
  It adds about 25 to 35 ms per computation (measured with R1). The finding and owner reads are two queries limited to the assets shown. Rows 1
  and 3 publish measured numbers with `EXPLAIN (ANALYZE, BUFFERS)`, row 3 both for an administrator and for a member with
  a narrow data scope, where filtering costs most.
## Interface

- `GET /api/v1/attack-surface/exposure-chains`, only new fields: `hops[].required`, `steps` (by asset id), `places`
  (`asset_id`, `name`, `asset_type`, `is_target`, `targets` with itself included, `score`). When there is no chain, also
  `summary.internet_facing_assets` and `summary.assets_with_serious_findings`; with R23
  `steps[].handled`.
- `GET /api/v1/attack-surface/attack-paths/{id}` stays and feeds `?target=`.
- An older server does not send the new fields. The page then leaves out what it cannot say.
- Shared components: `DataTable`, `DetailSheet`, `EmptyState`, `KevBadge`, `SeverityBadge`, and the flow canvas for one asset.
- Nothing blocks people, and there is no new setting.

## Pull requests

Each can be merged alone.

| # | Content | Requirements | Scenarios |
|---|---|---|---|
| 1 | Server: required steps, benchmark, comparison with removing each asset | R1 | 1, 2, 27 |
| 2 | Web: the list, the detail, one menu entry, the redirect, docs | R14, R17, R22, R24 to R32 | 26, 28 to 34 |
| 3 | Server: lead finding, owner, places, counts, summary; web: the two columns | R2 to R8, R33 | 3 to 10, 18 |
| 4 | Server and web: handled steps | R23 | 23 to 25 |

## Out of scope

- Proving a path, and changing the score formula.
- Crown jewels that can be reached but have no serious finding.
- Zooming and moving nodes, and exporting the graph.

## Open questions

| Question | Answer |
|---|---|
| 1. When a step has been fixed the assets are still connected. Mark the step as handled and list its paths last? | Yes, never hide them, as the last slice (R23) |
| 2. Which name stays in the menu? | "Attack paths" |
| 3. May a public asset that is excluded from scanning start a path? | Yes, as a marked step (R19) |
| 4. Is the picture with a list beside it the direction? | No, a list first; the graph shows one asset |

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/app/attack/required_steps_test.go`: scenarios 1, 2, 27 and benchmarks at 50,000 assets |
| R2 to R8 | `internal/app/attack` and a database test of the route: scenarios 3 to 10 |
| R24 to R31 | `web/src/app/(dashboard)/(prioritization)/__tests__/attack-paths-list.test.tsx`: scenarios 26, 28 to 32 |
| R32 | `web/src/config/__tests__/legacy-routes.test.ts`, `web/src/components/layout/__tests__/nav-pinned.test.tsx`: scenario 33 |
| R19 | route database test and page test, scenarios 17 and 18 |
| R23 | database test of the route and page test, scenarios 23 to 25 |
