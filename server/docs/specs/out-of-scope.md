# Out of scope means out of sight, never lost

- Status: Agreed
- Delivered so far: the stored state, the findings list, dashboards, the inventory and asset figures. Exposures,
  approval queues and deadlines follow.
- Design: [RFC-054 §23](../rfcs/RFC-054-scope-model.md)

## Problem

People mark an asset out of scope and expect its findings to leave their work. Today only a permanent "not ours" or
"retired" exclusion does that, by closing them. With a temporary exclusion or an archived asset, the findings stay in
every list, figure, deadline and alert. It is solved when that work is in no default view or figure, every page says how
much is hidden, and one click or the asset's return brings all of it back. "Do not scan" is different: the asset is the
organization's own and its findings are real work, so they stay, with a label.

## Requirements

**State**

- **R1.** An asset is out of scope while an active, approved, unexpired exclusion of any kind matches it, the
  organization marked it not its own, or it is archived. Path, finding type and scanner exclusions never count. The
  answer equals the inventory's scope status. The reason decides what follows, by one rule for assets, findings,
  exposures, counts and dashboards: **not ours, retired and archived hide; do not scan does not.** Of several reasons
  one that hides counts before do not scan. "Hidden" below means out of scope for a reason that hides.
- **R21. Do not scan is normal work.** Its assets, findings and exposures are listed and counted, with the label "Do not
  scan". Deadlines run, findings are assigned, announced, reported and ticketed. A finding there is never closed because a
  scan did not see it: nothing scans the asset.
- **R2.** The asset stores the reason and the start. Its findings and exposures, later ones included, carry the state. A
  change made by a person is applied within two minutes for up to 10,000 assets with 100,000 findings; an end date that
  passes, within five minutes more. Until then, and after an upgrade until the first pass has finished, the page says
  the change is being applied. If a pass fails, the flag keeps its last value, the page says so, and operators see a
  failed controller run in the metrics and the log.
- **R3. Nothing is lost.** Hiding deletes nothing, changes no finding's status and drops no result. When the reason
  ends, everything is back as it was.
- **R4. The flag never authorizes a scan.** Scans are decided by the scope entries and exclusions themselves, whatever
  the flag says. A failed update leaves the flag as it was.
- **R5.** Every asset that goes out of scope or comes back writes one audit entry with its cause and the open and
  critical findings concerned, and whether it is hidden; high severity when a critical-tier finding is hidden.

**Views**

- **R6.** Findings lists, counts, groups, quick views, export and queries leave hidden findings out by default, and show
  them on request. The page says how many are hidden and for which reasons ("15 archived, 4 retired"), and a shown
  finding says why. The REST list, the assistant, MCP tools, saved views, scheduled reports and webhooks follow the same
  default. The changelog tells API users how to get the old result (`out_of_scope=include`).
- **R7. Hidden counts stay inside the viewer's data scope.** Every number or row of hidden work is computed with the
  viewer's organization, data scope and campaign membership.
- **R20.** The asset inventory leaves hidden assets out by default, and its counts follow, computed inside the viewer's
  data scope. It shows how many are hidden, split by reason inside that data scope, with Show, the same control as on
  findings; a shown asset says its reason. A search that matches a hidden asset says so and offers Show. Pickers and
  forms that add an exclusion, change scope or unarchive still find hidden assets.
- **R8.** The asset page, and a finding opened by its link, always show the findings, with a note.
- **R9.** No figure counts them. Dashboards and the executive summary print one line: how many are open and critical,
  with the list.
- **R10.** Fixed means a fix: a finding that went away without one is in Closed and All, not in Fixed.
- **R11.** Exposures, services, technologies, certificates, relationships and attack paths follow the same rule: hidden
  for not ours, retired and archived, listed and counted with the label for do not scan. An attack path ends at a hidden
  asset; one that must not be scanned is a step like any other.

**Work**

- **R12.** A service deadline pauses while the finding is hidden and resumes with the time that was left. It never
  resets. The finding shows the pause; no warning or breach notice is sent during it. The total paused time stays on the
  finding after it is closed, and the deadline report says how many findings were paused and for how long.
- **R13.** Hidden findings cause no new-finding notice, threat alert or automatic AI triage. Findings that come back cause
  none either; those that first arrived while hidden give one summary notice for the batch that came back, never one each.
- **R14.** Work queues, suggestions and risk scores leave them out. A finding stays in its task; progress counts the
  in-scope members.
- **R15.** Exports and reports leave them out unless asked; asking is audited. A pipeline gate on an out-of-scope
  repository ends neutral and says why, never passed.
- **R16.** Results for a new asset that is out of scope are stored hidden and counted on the receipt.
- **R17.** An exclusion of a kind that hides a critical-tier finding asks for the existing confirmation of exclusions that
  close one: 409 `EXCLUSION_CLOSES_CRITICAL_FINDINGS` with the count, until the request carries `confirm_critical`. It is
  the same dialog and the same field, not a new blocking step.
- **R19.** An operator can switch hiding off for the whole installation. Everything hidden comes back, with no loss.
- **R22. Seen again.** When an archived or retired asset proves to be in use more than a day after it was hidden for that
  reason, the asset and its findings are visible again with the label "Archived, seen again" or "Retired, seen again".
  Proof is a scan or an imported file that reports a finding on it, an answer to a web, certificate or port scan, or a CI
  run on the repository; the time is when the source saw it, not when it was received. A mere listing (name lookups,
  certificate logs, a code host's repository list, an inventory, a sync of another platform) is no proof.
  Nothing a person decided is undone: the archive or the exclusion stays, and so does every scan rule. Findings that the
  retired exclusion closed are reopened, except those closed before the upgrade that brought this rule: they are reopened
  when a person brings the asset back, so the first pass changes no status, moves no ticket and announces nothing. A
  person answers, for one asset on its page or for many in the inventory: bring it back, or keep it hidden, which holds until the asset
  is brought back or hidden for another reason. Assets marked not ours or do not scan, and provider addresses the
  platform archived itself, are not affected.
- **R18.** Every query of findings or exposures, and every asset list, declares how it treats out-of-scope rows; a test refuses one that does not.

## Acceptance scenarios

1. **Hide** (R1, R2, R5, R6)
   - Given an asset with one open critical finding
   - When a temporary "retired" exclusion for it is approved
   - Then the finding leaves the list, "Out of scope hidden (1)" shows, and one high audit entry names the exclusion
2. **Nothing is lost** (R3)
   - Given scenario 1
   - When the exclusion ends, is removed or is switched off
   - Then finding, status, assignee, comments and exposures are as before, and one audit entry records the return
3. **Results while hidden** (R3, R16)
   - Given an exclusion that matches a host the organization does not have yet
   - When an import reports that host with two findings
   - Then all three are stored hidden, and the receipt accounts for every result
4. **The flag is not a permission** (R4)
   - Given an asset whose flag is clear but which an exclusion matches, and one still flagged after its exclusion ended
   - When a scan is requested for each
   - Then the first is refused by the exclusion, and the second is decided by the scope entries alone
5. **Update fails** (R4)
   - Given a pass that cannot write the flags
   - When it ends
   - Then the flags are unchanged, the page says the change could not be applied yet, the controller run counts as failed in
     the metrics, and closing and reopening still run; the next good pass clears both
6. **Limited data scope** (R7)
   - Given hidden findings on asset A, which the member may see, and on asset B, which they may not
   - When they open the list, ask for the hidden ones, or open their dashboard
   - Then they are told of A's only; a member with neither asset is told of none
7. **Another organization** (R1, R7)
   - Given the same host name in two organizations
   - When one excludes it
   - Then nothing changes in the other
8. **Open by link** (R8)
   - Given a hidden finding
   - When a person who may read it opens its link
   - Then it opens with a note; in another organization the same link answers 404
9. **Dashboard** (R9)
   - Given 28 hidden open findings, 3 of them critical
   - When a reader of findings opens the dashboard
   - Then no figure includes them and one line gives both numbers; without `findings:read` there is no line
10. **Deadline** (R12)
    - Given a deadline 5 days away, and another finding overdue by 2 days
    - When their assets are out of scope for 12 days
    - Then no notice is sent, and on return one has 5 days left and the other is overdue by 2 days
11. **Gate** (R15)
    - Given an out-of-scope repository
    - When its pipeline uploads results
    - Then the verdict is neutral with the reason
12. **Unknown filter value** (R6)
    - Given `out_of_scope=maybe`
    - When the list is requested
    - Then the answer is 400

13. **Time to take effect** (R2)
    - Given 10,000 assets that a new exclusion matches
    - When it is approved
    - Then the page says "being applied" at once, and all are hidden and the note is gone within two minutes
14. **Short exclusion** (R13)
    - Given an asset with 50 findings
    - When it is excluded for two hours, 10 more findings arrive meanwhile, and the exclusion ends
    - Then hiding sends no notice, and coming back sends one summary for the 10 and none for the 50
15. **Paused time is reported** (R12)
    - Given a finding that was paused for 12 days and then fixed
    - When a person opens it, or the deadline report
    - Then the finding still says "paused 12 days", and the report counts it with its paused time
16. **Other readers** (R6)
    - Given one visible and one hidden finding
    - When the REST list, the assistant, an MCP tool, a saved view, a scheduled report and a webhook run
    - Then each has the visible one only; the REST list with `out_of_scope=include` has both
17. **Confirmation** (R17)
    - Given an asset with an open critical finding
    - When a temporary "not ours" exclusion for it is sent without `confirm_critical`
    - Then the answer is 409 with the count and nothing is written; with it, the exclusion is saved
18. **Switched off** (R19)
    - Given hidden findings
    - When the operator turns hiding off and restarts
    - Then every flag is cleared by the first passes and all findings are in the lists and figures again

19. **Inventory** (R20)
    - Given one asset in scope, one hidden asset the member may see and one they may not
    - When the member opens the inventory
    - Then it lists and counts the first only and says one is hidden; Show adds the second, never the third
20. **Search for a hidden asset** (R20)
    - Given a hidden asset named fragile.example.com
    - When a person searches the inventory for "fragile"
    - Then the page says "1 match is out of scope" with Show; without a hidden match it says nothing of the kind
21. **Forms still find it** (R20)
    - Given a hidden asset
    - When a person adds an exclusion, changes scope or unarchives, and looks for it in that form
    - Then the form finds it, marked out of scope; a member without it in their data scope does not find it

22. **Do not scan** (R1, R21)
    - Given an asset with one open critical finding, a deadline and an owner
    - When a "do not scan" exclusion for it is approved
    - Then the finding is still in the list and every count, labeled "Do not scan"; nothing is said to be hidden; its
      deadline warns and is overdue on time; it can be assigned, announced, reported and ticketed
23. **A scan that did not see it** (R21)
    - Given a finding on a "do not scan" asset
    - When a clean run that also mentions the asset ends without the finding
    - Then the finding stays open; after the exclusion ends, the next such run closes it
24. **Two reasons** (R1)
    - Given an archived asset with a "do not scan" exclusion
    - When the pass runs
    - Then it stays hidden, as archived; when it is unarchived it is visible, as "do not scan"
25. **After an upgrade** (R2)
    - Given an organization with exclusions and no finished pass
    - When a person opens the findings
    - Then the page says the change is being applied until the pass that leaves nothing to do
26. **Seen again** (R22)
    - Given an asset with an open critical finding that a person archived ten days ago
    - When a scan reports a finding on the asset
    - Then the finding is in the lists again, the asset is still archived and says "Archived, seen again", and one audit
      entry says so
27. **The last scan does not count** (R22)
    - Given an asset archived in the morning
    - When a scan that had already run reports it in the evening
    - Then it stays hidden
28. **Kept hidden** (R22)
    - Given scenario 26
    - When a person chooses Keep archived and the asset is reported every day after that
    - Then it is hidden and nobody is asked again; a member without the asset in their data scope, or without
      `assets:write`, cannot answer
29. **Only listed** (R22)
    - Given an asset archived ten days ago
    - When name lookups report it every day for a week, or the code host lists the repository
    - Then it stays hidden
30. **A CI run** (R22)
    - Given the repository of scenario 29
    - When a CI run scans it
    - Then it is visible, "Archived, seen again", and stays so after the run is cleaned up
31. **An old file** (R22)
    - Given an asset archived ten days ago
    - When a person imports today a file of a scan from last month, dated in the file or on its findings
    - Then it stays hidden; a file of today's scan brings it back
32. **To the right exclusion** (R22)
    - Given a retired asset seen again whose exclusion is a wildcard or a range
    - When a person opens the exclusions from the question
    - Then the page is searched for the asset and shows the entry that covers it
33. **The first pass is quiet** (R22)
    - Given an asset retired long before the upgrade, with a ticketed finding past its deadline that the exclusion closed,
      and reported since
    - When the first pass after the upgrade runs
    - Then the asset is visible, "Retired, seen again", the old finding stays closed, no ticket moves and no notice is sent;
      a new finding stays open, and the old one opens when a person ends the exclusion
34. **Many at once** (R22)
    - Given several assets in the inventory that were seen again, and one that was not
    - When a person selects them and chooses Keep hidden, or Bring back
    - Then the answer is saved for those that were seen again and the others stay as they are

## Permissions and isolation

- Who may do it: whoever may manage exclusions, decide ownership or archive assets today. No new permission.
- Data scope: applied before the out-of-scope filter, so asking for hidden rows never adds a row (R7).
- Another organization: every statement names one organization; its findings answer 404.
- What could be abused: hiding a finding by excluding its asset. One audit entry per asset, high for a critical-tier
  finding (R5), the dashboard line (R9), the confirmation (R17), a deadline that pauses but never resets (R12), and
  Strict governance's second approver, when on.
- Audit: `asset.out_of_scope`, `asset.back_in_scope`, `asset.kept_hidden`; exports that include hidden rows.

## Data

- Migration: two columns on assets, one on findings and one on exposures, a trigger that copies the state to new rows,
  three partial indexes, one small table with the progress of each
  organization's last change, and the findings roll-up index rebuilt with the new column, without blocking writes. Later:
  pause columns on findings, and two more states in the dashboard facts.
- The rule itself is one database function, `out_of_scope_hides(kind)`, asked by the triggers, the passes and every
  query of assets. Changing it is one migration; the next pass corrects the stored copies.
- Existing data: **the upgrade changes what every organization sees, so the owner approves it before production.** No
  migration backfills, but the first background passes after the upgrade set the flag on what is already out of scope, at
  most 1,000 assets or 2,000 rows per transaction, skipping rows somebody is editing. Only the flag and the pause change: no status, and
  `updated_at` keeps its value, so nothing looks edited that day. From
  then on those findings, archived assets' included, are hidden. A read-only query gives the totals beforehand. Dashboard facts are recomputed; stored daily snapshots are kept, so a trend may step on that day.
- Switch off: `SCOPE_HIDE_OUT_OF_SCOPE=false` (R19) before the upgrade keeps the first pass from hiding anything; set
  later, it brings everything back.
- Undo: removing the exclusion or unarchiving the asset clears the flag. Rolling the migration back drops the columns.
- Size: measured with 200,000 findings, 20,000 assets and 200 exclusions in one organization. First pass: 1,993 assets in
  3.3 s and 21,923 rows in 7.5 s, longest transaction 0.9 s. A pass with nothing to do: 0.4 s. Default count: 71 ms with
  the filter and new index, 61 to 100 ms without the filter.

## Interface

- Findings page: "Out of scope hidden: 15 archived, 4 retired" with Show; shown rows are dimmed and carry an "Out of
  scope" badge with the reason.
- Label "Do not scan" on the visible, undimmed row and on the finding's page.
- Inventory: the same control as findings; a search says "1 match is out of scope".
- Dashboard line: "Out of scope: 28 open findings (3 critical)".
- API: `out_of_scope=exclude|only|include`, `exclude` by default; `asset_out_of_scope` on a hidden finding,
  `asset.out_of_scope_kind` with the reason of any out-of-scope asset; `out_of_scope_reasons`, the count per reason,
  beside the rows of a list with `only`.
- Installation switch `SCOPE_HIDE_OUT_OF_SCOPE`, on by default, for operators. No organization setting.
- Findings and Scope pages: "Applying your scope change" while R2 is at work.
- Nothing new blocks people: R17 reuses the existing confirmation.

## Out of scope

- A personal "always show" preference, and a separate finding status.
- What closes a finding: RFC-054 §20 stays as it is.

## Open questions

| Question | Answer |
|---|---|
| Do archived assets hide their findings too? | Yes |
| Does "do not scan" hide? | No: a visible row with a label (R21) |
| Is the filter named `out_of_scope`? `scope` already means internal or external on assets. | Yes |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `postgres`: `TestScopeFlags`, `TestScopeFlagMatchesInventory`, `TestScopeFlagsBatches` |
| R1 (the rule) | `postgres`: `TestOutOfScopeRuleHasOnePlace`, `TestOutOfScopeRuleIsLive_DB`, `TestOutOfScopeRule_StoredFlagsAreCorrected_DB`, `TestOutOfScopeRule_AReasonThatHidesWins_DB` |
| R21 | `routes`: `TestDoNotScanStaysNormalWork`; `controller`: `TestSLAEscalation_DoNotScanKeepsRunning_DB`; `postgres`: `TestCoverageStale_UnscannedAssetNeverCloses_DB` |
| R2 (time, progress) | `scope`: `TestEffectsKickFinishesLargeChange`; `postgres`: `TestScopeEffectState`, `TestScopeEffectState_ScheduledPassIsRecorded`; the page: to write |
| R3 | `TestScopeFlags`; assignee, comments and import: to write |
| R4 | `scope`: `TestEffectsFlagFailureKeepsClosing`, `TestEffectsReconcileAll`; scan gate with a stale flag: to write |
| R5 | `TestScopeFlagsAudit` |
| R6, R7 | `routes`: `TestFindingsListLeavesOutOfScopeOut` (the split by reason included); web: `out-of-scope-chip.test.tsx` |
| R7, R9 | `TestDashboardFacts_OutOfScope_DB`, `widgets`: `TestOutOfScopeLine` |
| R8 | to write |
| R10 | `TestFindingsFixedLeavesObsoleteOut`, `TestDashboardFactLens_ObsoleteMatchesGo_DB` |
| R11 to R17 | to write, each with its pull request |
| R19 | `TestScopeFlagsSwitchOff` |
| R20 | `routes`: `TestInventoryLeavesOutOfScopeOut`; `assetlist`: `TestWithAssetDefaults`; web: `inventory-out-of-scope.test.ts`, `out-of-scope-chip.test.tsx`, `asset-name-cell.test.tsx` |
| R22 | `postgres`: `TestScopeFlags_SeenAgain`, `TestScopeFlags_SeenAgainNewReason`, `TestScopeFlags_SeenAgainEvidence`, `TestScopeExclusionSearch_CoveringEntry`; `integration`: `TestSeenAgain_EvidenceOfUse`; `routes`: `TestAssetKeepHidden`; web: `seen-again-callout.test.tsx`, `out-of-scope-chip.test.tsx` |
| R18 | `TestFindingReadsDeclareOutOfScope`, `TestAssetReadsDeclareOutOfScope` |
