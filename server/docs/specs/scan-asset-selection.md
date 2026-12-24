# Scan targets by tag or filter

- Status: Agreed
- Design: none of its own. Builds on [RFC-068](../rfcs/RFC-068-dynamic-scan-targets.md) (targets resolved at every run),
  [RFC-128](../rfcs/RFC-128-smart-asset-groups.md) (smart groups) and the
  [list query contract](../architecture/list-query-contract.md) (the filter language).

## Problem

To scan "everything tagged env:prod" a person must leave the scan form, build an asset group and come back. The form's own
asset list has no tag filter, and "select all matching" copies today's names, so assets added later are never scanned. It
is solved when a person writes the rule in the form, sees how many assets match, and every run follows the inventory.

## Requirements

**The rule**

- **R1.** A scan can hold one asset rule, `asset_selection`: `{"v": 1, "filter": {...}}`, the filter of
  `POST /assets/search` and nothing else (no `q`, `sort`, `page`). It adds to direct targets and groups, without
  duplicates. A scan needs at least one of the three.
- **R2.** The server accepts only the fields allowed for the purpose `scan`: `tag`, `tag_all`, `type`, `name`,
  `criticality`, `exposure`, `environment`, `internet_facing`, `crown_jewel`, `business_unit`, `owner`, `technology`,
  `provider`, `domain`, `ip`. A rule without a condition, an unknown field, or an id the organization does not have is
  refused with 400.
- **R3.** The rule is stored, never a list of matches. A preview or a save never freezes it.

**Every run**

- **R4.** Each run resolves the rule on the server when it starts: scheduled, "Run now", retry and automation alike. The
  targets are then fixed for that run and are its record.
- **R5.** It is resolved as the scan's owner, in the data scope the owner has at that moment, whoever starts the run. When a
  person starts it, their own data scope also applies: a match outside it is left out and counted, without its name.
- **R6.** A match is dispatched by asset id through the existing target gate, like a group member: exclusions, ownership,
  data scope, private ranges, intensity ceiling, zones and scanner type. The rule authorizes nothing. Like the members
  of a group, its matches never go to shared sensors.
- **R7.** An asset that is archived, excluded or marked not the organization's own is never scanned. This is decided from the
  scope entries and exclusions themselves, not from a stored "out of scope" flag. The run says how many were left out and
  why.
- **R8. Nothing matches.** The rule can be saved, with a note. A run with other targets goes on and warns. A run with none is
  refused with `SELECTION_NO_MATCH`: an automatic one is recorded as blocked, the schedule stays on, nobody is alerted. The
  scan list and the scan page say "Matched nothing since (date)", the date of the first run in the unbroken row of runs
  without a match, so a rule that stays empty is seen. The next run with a match clears it.
- **R9. Too many.** At most 10,000 targets per run after the gate, and at most 20,000 matches before it, the limits groups
  have. Over either, the run is refused with `SELECTION_TOO_LARGE`; it never scans a part. A rule over 20,000 matches is
  not saved.
- **R10. Owner.** A scan with a rule needs an owner, also when it has no schedule. If the owner is suspended, deactivated or gone,
  every run is refused with the existing owner codes; a scheduled scan is paused and administrators are told once, as
  today. A smaller data scope means fewer matches at the next run. After "Take ownership" the rule is resolved as the new
  owner. An owner who is active but no longer holds a role with `assets:read`, or whose membership has ended, is refused
  with `SELECTION_OWNER_NO_ACCESS`.
- **R11.** A rule that can no longer be read, or names a business unit or owner that no longer exists, refuses the run with
  `SELECTION_INVALID`. It is never read as "no condition".

**Control**

- **R12.** Only the owner, or someone whose data scope is the whole organization, may edit a scan that has a rule. Others get
  403 and may clone it, unless something in it is hidden from them (R19); the clone is resolved as them.
- **R13.** An approval covers the content of the rule and the owner it is resolved as. Changing either needs a new approval; a
  different set of matches does not. The approval rules (tags, criticality, number of targets) read the same resolved
  list the run uses. Approvals of scans without a rule stay valid.
- **R14.** A tag the rule reads is a governed tag while the scan is not archived. A person needs `scans:write` as well as
  `assets:write` to add or remove it. An import may still add a tag the rule includes, and may not add one it excludes.
  The strictest use of a tag wins: one that a team access rule, or any other rule closed to imports, also reads stays
  closed to them. The scan page says that imports can add assets to the selection.
- **R15.** Audit: creating or editing the scan records the rule before and after. Every run, refused ones included, records the
  rule, the owner it was resolved as, the number matched, left out and sent, and a hash of the sorted asset ids.

**Form and reuse**

- **R16.** `POST /assets/selection/preview` answers for the caller, inside their data scope, and stores nothing. It takes the
  rule and a purpose, so other features can use it later with their own fields and limits.
- **R17.** The form shows the number of matches while the rule is edited, how many are out of scope, and the first 20. The review
  step repeats rule and number. Above 500 assets, starting or scheduling asks once, with the number on the button. The API
  does not ask, but the answers of the preview and of saving a scan with a rule contain the number of matches.
- **R18.** Edit, clone, export, import, the workflow preview and the approval preview carry the rule.
- **R19. Names.** A `name`, `domain` or `ip` condition can name one asset. A reader with a limited data scope is shown its value
  under the same test as a typed target: in scans the owner always sees it. Otherwise the whole value is left out, the
  condition stays and says so (`value_hidden`), and counts and other conditions stay. This holds in every answer: scan, list,
  export, runs, and an approval's definition and changes. If the data scope cannot be read, the value is left out. A rule
  with a value left out is refused wherever a rule is taken in, never saved without that condition. A scan with a target
  or a rule value left out is not cloned by that reader: a copy would show it to its new owner.

## Acceptance scenarios

1. **Living rule** (R1, R3, R4)
   - Given a daily scan of `tag is env:prod` with 3 matches
   - When a fourth asset gets the tag and one loses it
   - Then the next run sends the 3 that match now; the previous run still shows its own 3
2. **Run now** (R4)
   - Given a preview of 124 and one more match since
   - When the person presses "Run now"
   - Then the run resolves again and records 125
3. **Owner's data scope** (R5)
   - Given an owner who sees team A's assets, and `env:prod` on assets of teams A and B
   - When the schedule runs
   - Then only team A's are sent, and neither run nor audit entry mentions B's
4. **Started by someone with less access** (R5)
   - Given an owner who sees everything and a member who sees team A only
   - When the member starts the scan
   - Then only team A's assets are sent, and the rest is a number without names
5. **Another organization** (R2, R5)
   - Given the same tag in two organizations
   - When one previews, saves and runs
   - Then nothing of the other is counted or sent; a business unit id of the other gives the same 400 as an unknown id, and
     its scan answers 404
6. **Out of scope** (R6, R7)
   - Given matches where one is excluded, one is archived and one is marked not ours
   - When the scan runs
   - Then none is sent, the run gives the reason and number, and a wrong or late out-of-scope flag changes nothing
7. **Internal assets** (R6, R7)
   - Given a match with a private address that a scan zone covers
   - When the scan runs
   - Then it is sent to that zone's sensor; without a zone it is left out with the existing reason
8. **Nothing matches** (R8)
   - Given a scheduled scan whose rule matches nothing
   - When it is due
   - Then the run is blocked with `SELECTION_NO_MATCH`, the schedule stays on, and no alert is sent
   - And after a second such run the list and the scan page still show the date of the first; a run with a match clears it
9. **Too many** (R9)
   - Given a rule that leaves 10,001 targets after the gate
   - When it runs
   - Then nothing is sent and the refusal names the number and the limit
10. **Owner suspended** (R10)
    - Given a scan with a rule whose owner is suspended
    - When it is due, or someone presses "Run now"
    - Then both are refused, and only the due run pauses it; after "Take ownership" and resume it runs with the new owner's
      data scope
11. **Broken rule** (R11)
    - Given `not (business unit is X)` and X is deleted
    - When the scan runs
    - Then it is refused with `SELECTION_INVALID`; it does not scan everything
12. **Edit by another member** (R12)
    - Given a member with `scans:write` and a limited data scope
    - When they change rule, scanner or schedule of someone else's scan that has a rule
    - Then the answer is 403 and nothing changes
13. **Approval** (R13)
    - Given approvals are on and the scan is approved
    - When the matches change
    - Then it still runs; when the rule or the owner changes, it waits for a new approval
14. **Approval rule reads the matches** (R13)
    - Given an approval rule for critical assets and a selection that matches one
    - When the scan is started without approval
    - Then it is refused
15. **Governed tag** (R14)
    - Given a scan of `env:prod` except `decommissioned`
    - When a person without `scans:write` sets `env:prod`
    - Then the answer is 403; an import that sends both tags stores `env:prod` and drops `decommissioned`
16. **Tag with two uses** (R14)
    - Given `env:prod` is read by a scan's rule and by a rule that gives a team access
    - When an import sends `env:prod`
    - Then the tag is dropped; once the team access rule is gone, the next import stores it
17. **Bad rules** (R1, R2)
    - Given an empty filter, an unknown field, a field outside the list, or a body with `q`
    - When it is saved or previewed
    - Then the answer is 400 and names the field, without repeating the value
18. **No access to assets** (R16)
    - Given a member without `assets:read`
    - When they open the form or send a rule
    - Then the source is not offered and the API answers 403
19. **Phone** (R17)
    - Given a screen 390 px wide
    - When a person adds a tag, reads the number and starts the scan
    - Then it works without sideways scrolling, in English and Vietnamese

## Permissions and isolation

- Who may do it: `scans:write` with `assets:read` to save a rule, `scans:execute` to run it. The preview needs `assets:read`.
  An API key needs a user behind it. No new permission.
- Data scope: R5, R12 and R16. A preview count never includes assets the caller cannot see.
- Another organization: the organization comes from the session; every query is limited to it.
- What could be abused: pulling in assets one cannot see (R5, R12), widening a scan by changing a tag (R14, and the gate in
  R6), growing an approved scan (R13), widening by deleting what a condition names (R11), costly filters (R2, R9, the filter
  language's own limits, and a 5 second statement limit).
- Audit: R15, on the existing scan events.

## Data

- Migration: a nullable `scans.asset_selection jsonb` limited to 32 KB, a nullable `scans.asset_selection_empty_since`, and the check that a scan has a target also accepts a
  rule. No backfill; `scans` is small.
- Existing data: unchanged. Rolling back drops the rules: a scan that had only a rule stays and its runs are refused for having
  no target.
- Size: measured with 500,000 assets in two organizations, 250 scope entries and 200 exclusions (median of 5). Resolving a
  rule: at most 0.4 s for any rule tried, up to 20,000 assets. Preview: 0.2 to 0.4 s for 1,000 matches, 0.7 to 0.8 s for 10,000
  and 1.5 s for 20,000. The goal of 0.5 s is met by small and middle rules only; the form waits for a pause in typing
  and keeps the last number until the next one arrives.

## Interface

- New scan and Edit scan, Targets: a button "By tag or filter" beside "From inventory". It opens the shared
  selection editor: "Assets" and "Except", one row per field, "Add". Fields in the menu: Tag (any or all), Type, Criticality, Exposure,
  Environment, Owner, Business unit, Technology, Domain, Address range. It is a tab of the same sheet the other sources open in.
- Text: "124 assets match", "6 out of scope, left out", "See list", "Checked again at every run", "No assets match now". When
  a rule reads a tag: "Imports can add assets to this selection". An empty rule: "Matched nothing since (date)". When
  the editor is not the owner: "Only assets that (owner's name) may see are scanned".
- The target list shows the rule as one entry. The scan page shows the rule; the run page shows rule and numbers.
- API: `asset_selection` on `POST /scans` and `PUT /scans/{id}` (omitted: unchanged, `null`: removed), on `GET /scans/{id}`,
  export and import, `POST /scans/workflow-preview` and `POST /scans/approval-preview`; `selection` on `GET /scan-runs/{id}`;
  `asset_selection_matched` in the answer of create and update, `asset_selection_empty_since` on the list and the detail.
- `POST /assets/selection/preview` with `{"purpose": "scan", "selection": {...}}` answers `matched` (at most 20,000, then
  `matched_capped`), `out_of_scope`, `not_covered`, `limit`, `over_limit` and `sample` (20, none out of scope). The counts are advice; the gate decides at the run.
- No new setting.

## Out of scope

- The other places that pick assets, bulk actions by rule, "Save as group" and moving smart groups to this format. They reuse
  the format, the resolver, the preview and the editor.
- A group as a condition inside the rule: pick groups next to it. Conditions a scan itself changes, such as last seen or coverage.
- `env:*`, tag counts in suggestions, quick scan, and scans the platform manages.
- How out-of-scope assets are hidden in lists.

## Open questions

| Question | Answer |
|---|---|
| May an import still add a tag that a scan rule includes? | Yes, unless another rule closes the tag to imports (R14). |
| Is "Run now" live, or fixed to the list the person saw? | Live (R4). |
| Does a run with no match count as a problem? | No alert; the list and the scan page show since when (R8). |
| Is the large-scan question asked by the API too? | No, only in the form; the API answers contain the number (R17). |
| Must the owner still hold `scans:write` at a scheduled run? | Not here. A role check belongs to all scheduled scans. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `assetlist`: `TestParseSelection_AllowedFields`, `TestParseSelection_Refused`; `routes`: `TestSelectionPreview_BadRules` |
| R2, R16 (other organization) | `routes`: `TestSelectionPreview_OtherOrganization` |
| R1, R3, R17 (the API) | `routes`: `TestSelectionResolve_FollowsTheInventory`; `server`: `TestScanSelection_SaveReadEdit_DB`; `postgres`: the tests of `scan_asset_selection_db_test.go` |
| R4, R5, R6 | `routes`: `TestSelectionResolve_AsTheOwner`; `scan`: `TestSelectionRun_JoinsTheOtherTargets`, `TestSelectionRun_PassesTheGate`, `TestSelectionRun_StarterSeesLess`, `TestSelection_StaysOnOwnSensors`; `server`: `TestScanSelection_Run_DB` |
| R7 | `routes`: `TestSelectionResolve_ArchivedAndExcluded`; `scan`: `TestSelectionRun_PassesTheGate` |
| R8 | `scan`: `TestSelectionRun_NoMatch`; `server`: `TestScanSelection_Run_DB` |
| R9 | `assetselection` (app): `TestPreview_Limits`, `TestResolveAs_AllOrNone`; `postgres`: `TestSelectionReads_StopAtTheLimit`; `scan`: `TestSelectionRun_ResolverRefuses` |
| R10 | `assetselection` (app): `TestResolveAs_FailsClosed`; `routes`: `TestSelectionResolve_PersonWithoutAccess`; `scan`: `TestSelectionRun_NeedsAnActiveOwner` |
| R11 | `routes`: `TestSelectionResolve_MissingReference`; `scan`: `TestSelectionRun_ResolverRefuses`, `TestSelectionRun_UnreadableRule` |
| R12 | `scan`: `TestSelection_WhoMayEdit`, `TestSelection_UnchangedRuleStaysEditable`; `server`: `TestScanSelection_WhoMayEdit_DB` |
| R13 | `scan`: `TestSelection_ApprovalReadsTheRunsList`; `server`: `TestScanSelection_Approval_DB` |
| R14 | `assetlist`: `TestSelection_TagsRead`; `taggov`: `TestScanSelectionSource_Imports`; `server`: `TestScanSelection_GovernsTags_DB` |
| R15 | `scan`: `TestSelection_RefusedAutomaticRunIsAudited`; `server`: `TestScanSelection_Run_DB`, `TestScanSelection_SaveReadEdit_DB` |
| R16 | `routes`: `TestSelectionPreview_InsideDataScope`, `TestSelectionPreview_NeedsAssetsRead`, `TestSelectionPreview_ScopeNumbers`, `TestSelectionPreview_SharesHeavyReadCap`; `postgres`: `TestSelectionCounts_MatchTheScopeStatus` |
| R2, R16 (on a scan) | `server`: `TestScanSelection_Refusals_DB` |
| R18 | `server`: `TestScanSelection_ExportImport_DB`, `TestScanSelection_WorkflowPreview_DB`, `TestScanSelection_WhoMayEdit_DB` (clone) |
| R19 | `assetselection`: `TestHideValues`; `handler`: `TestReaderNames_RuleFailsClosed`; `server`: `TestScanRuleNames_ScanAndRuns_DB`, `TestScanRuleNames_Approval_DB`, `TestScanRuleNames_Exceptions_DB`, `TestScanRuleNames_Writing_DB`, `TestScanRuleNames_CloneRefused_DB`, `TestScanRuleNames_EveryAnswer_DB` |
| R17 (the form), scenario 19 | web: `asset-selection.test.ts`, `asset-selection-editor.test.tsx`, `scan-form-selection.test.ts`, `selection-notes.test.tsx`; browser: `77-scan-by-tag-or-filter.spec.ts` (1440 and 390 px, English and Vietnamese) |
