# Finding detail: page and drawer

How `/findings/[id]` and the findings drawer are laid out, and why. The code is in
`src/app/(dashboard)/findings/[id]/page.tsx`,
`src/features/findings/components/detail/` and
`src/features/findings/components/finding-detail-drawer.tsx`.

## The job

A finding page has to answer five questions on the first screen, without scrolling
or switching tabs:

| Question                           | Where it is answered                                                                                     |
| ---------------------------------- | -------------------------------------------------------------------------------------------------------- |
| What is it?                        | Header: type, CVE / CWE (linked), and the title, which wraps                                             |
| How bad is it for **us**, and why? | "Why it matters": the P-class, the classifier's reason, and the signals behind it                        |
| Where is it?                       | Properties rail: the asset with its type, criticality and exposure                                       |
| How do I fix it?                   | "Fix": the one concrete action for this type of finding                                                  |
| Who owns it, and by when?          | Properties rail: status and whose turn it is, severity, assignee, SLA due date with days left or overdue |

Everything else (description, code, request and response, identifiers, raw scanner
metadata) is one tab or one disclosure away; activity and comments are one click away
in the activity panel.

## Patterns this layout uses

- **The fix comes first**, with the fixed-in version and the one action that
  applies (upgrade, rotate, reconfigure); the other actions sit under "⋯".
- **Properties live in a right rail** (status, severity, assignee, tags, SLA);
  the narrative is in the main column. Empty fields are hidden.
- **The body is a fixed order of collapsible sections:** risk (CVSS, EPSS, KEV),
  remediation, details, evidence, related, activity. Rule help folds behind
  "Show more".
- **The pane differs by finding type:** code findings show the source-to-sink
  path next to the code; secrets show validity (Active / Inactive / Unknown)
  with a re-verify action and the token's metadata.
- **Priority factors are visible, not hover-only.** Global threat data is
  labelled as global, and attack paths and combined exposures are shown as the
  reason an issue matters.
- **A dismissal needs a reason**, and the reason goes into the timeline.
- **The Evidence tab shows every source.** It starts with the evidence people add: one editor (text, files that are
  picked, dropped or pasted, and a link) and one list of notes and files, newest first. Files are offered on manual,
  bug bounty and red team findings. A pentest finding keeps its evidence in its campaign and shows its uploaded files
  as a block of their own, with "No evidence" only when every source is empty. Tool evidence, re-verify and validation
  results, code and attachments follow when they exist; the compliance controls card comes last. No tab of this page carries a
  number, and the notes are read when the Evidence tab opens. Uploaded files are loaded through the API client; a failure shows a row with Retry.
- **A request waiting on someone is visible where you are.** While a
  false-positive or accepted-risk request is pending, `FindingApprovalBand`
  (page and drawer) shows the requested status, who asked, when and why, whatever
  the finding's status is. The requester is named as on the approvals inbox (the
  API names current members only; anyone else reads "Former member", an AI or
  integration request names its source). The requester can cancel it there; an
  approver decides in place with the queue's decision controls (`QueueDecisionActions`,
  outline, named "Approve {status} request"), so the header's main action stays the
  one filled button; everyone else reads it. The buttons are cosmetic: the API decides
  who may cancel or approve.
- **The AI check is opt-in and permission-aware.** The header button shows only to a
  user who may run it (`ai:work:assign`) in an organization that turned the AI check
  on (Settings > AI). Without `ai:runs:read` the page sends no AI triage request
  and shows no error. The "AI analysis" section on Overview is read from the finding's
  own AI triage endpoint (`/findings/{id}/ai-triage`), so it stays after newer
  comments and activity.

## Principles

1. **Answer first.** The header, then why it matters, then the fix. Properties go in
   a rail. Details go in tabs.
2. **Priority is about us, not the CVE.** Show the P-class with its reason and the
   signals that produced it. Group the signals:
   - exploitation: KEV, exploit maturity, EPSS
   - exposure: internet-facing, reachable from N entry points
   - business impact: asset criticality and exposure

   Each chip says whether it raises or lowers the priority (a coloured dot, plus
   hidden text for screen readers). Show only facts the data has; never invent
   "no exploit" when there is no advisory.

3. **One concrete fix, by type.** Lead with the action and its exact command. Put
   the full remediation plan one click away.
4. **The properties rail is the only place for state.** Status (with whose turn it is under it), severity, priority,
   assignee, SLA, asset, source, first and last seen, tickets, tags and ID each
   appear once. Rows without a value are hidden.
5. **Activity is a panel, not a tab and not a permanent column.** The old layout
   gave a third of the width to a feed with one entry; the Activity tab that
   replaced it grew into a long scroll once people commented. The rail now ends
   with an "Activity · N comments" summary that opens the shared ActivityPanel
   (`docs/ui/activity-panel.md`); `?tab=activity` links open it too.
6. **The page and the drawer share their parts,** so they cannot disagree:
   `toFindingDetail`, `useFindingTriage` (including the approval rule),
   `FindingWhyItMatters`, `FindingFixCard`, `FindingProperties` and
   `FindingActivity` (the activity summary and panel, also in the pentest sheet).
   Status, severity and assignee are locked by one helper, `isTriageLocked`, for
   findings people wrote (pentest, bug bounty, red team, manual), in the rail and in
   the drawer header. Undo of a status change asks for the note again when the
   previous status needs one.
7. **No extra round trips.** `GET /findings/{id}` embeds the CVE record, the
   package and the asset context (api PR "the finding detail embeds its CVE record
   and affected package"). The priority score breakdown is fetched only when "How
   this was scored" is opened.
8. **Honest states.** A missing or refused finding shows one "not found" copy (no
   way to tell the two apart), with no error toast and a single request: the
   activity and comment reads wait for the finding. A server or network error
   shows "could not load" with a Retry instead. A section whose read fails (the
   task band, ticket links, the retest check) shows an error row with Retry, never
   a blank or "—"; a 403/404 on a section keeps it hidden.
9. **House style.** Theme tokens only (the palette-drift gate). Monospace only for
   identifiers, versions, paths and code. Sentence case. A skeleton shaped like the
   page.

## Layout

The page is built from the detail kit (`docs/ui-style-contract.md`, "Detail pages").

```
Findings > CVE-2024-21538                          (top bar breadcrumb)

[Vulnerability] [CVE-2024-21538] [CWE-1333]                        <  2 of 27  >
cross-spawn ReDoS vulnerability                      [...] [AI check] [main action]
Overview | Evidence 4 | Validation 2 | Remediation | Related | Details
------------------------------------------------------------------------------
[!] SLA breached: 143 days overdue                   Status     [New v]
                                                                Waiting for review
                                                     Severity   [High (7.5) v]
Why it matters                                       Priority   P1
  P1 Urgent, fix within 30 days                      SLA due    May 12, 2026
  Exploitation   Exposure          Impact                       143 days overdue
  > How this was scored                              People
Fix  Remediation plan >                              Assignee   [Unassigned v]
  Upgrade cross-spawn 7.0.3 to 7.0.5                 Watchers   2 watching  [bell]
Scanner output                                       ---------------------------
  > Show output                                      Asset      demo-web-storefront
Proof of fix                                         Found by   SCA, npm-audit
  o Not proven yet  Critical: needs a passing ...    First seen May 7, 2026
  One row per method: name, state, its own actions
                                                     Tickets, Tags, ID
                                                     [ Activity, 3 comments  > ]
```

- **Header** (`FindingHeader` on `DetailPageHeader`): type and identifier chips, the place in the list the
  finding was opened from ("2 of 27" links back to that list; previous and next, also `k` and `j`), the title,
  one main action, one secondary one (AI check) and a More menu (Copy link, Copy finding ID, Check reachability,
  Add to task when it is not the main action, Create ticket, Mark as duplicate). Check reachability only asks
  whether the target still answers and never changes the status; where the verification plan says a safe check
  cannot run (a file in a repository, a secret, a closed finding) it is off, with the plan's reason. Running the
  check that found the problem again is Retest, the one button for it. Who found it is said once,
  in the properties.
- **Main action** (`FindingMainAction`), chosen by the finding's state; when the state's action is not
  available to the viewer, the next row applies:

  | State                              | Main action       | Gate (the same as elsewhere on the page)                                   |
  | ---------------------------------- | ----------------- | -------------------------------------------------------------------------- |
  | Duplicate of another finding       | Open the original | none (a link)                                                              |
  | Fix applied, and a retest can run  | Retest            | `findings:verify` and the server's `can_retest` (the Proof of fix section) |
  | In progress                        | Mark fix applied  | status permission, not a people-written finding, the lifecycle's move      |
  | Resolved, accepted, false positive | none              | (Add to task stays in More)                                                |
  | Any other state                    | Add to task       | task write permission, the remediation module, not a pentest finding       |

  Mark fix applied asks the lifecycle for the move when clicked (as the status menu does) and then takes the
  status menu's path: the note dialog, the organization's move fields, approvals and Undo are unchanged.
  A status change offers Undo only when the lifecycle, asked again after the change, allows the way back.

- **Watchers** row: the summary ("2 watching") opens the manage sheet; your own Watch toggle is an icon button
  named by its action ("Watch this finding", "Stop watching this finding"), pressed while you watch.
- **Tabs**, right under the header, kept in the URL (`?tab=`): Overview (why it matters, the fix, the scanner
  output, proof of fix), Evidence, Validation (only when there is a result or a reachability check to run),
  Remediation, Data flow (`attack-path`, only with a data flow), Pentest details (findings people wrote),
  Related, Details (analysis, description, type sections, scores, identifiers, sources, discovery, import
  history).
- **Bands** (approval request, SLA overdue, remediation task) sit above the panel on every tab.
- **Properties** (`FindingProperties` on `PropertyList`): a rail beside the panel from 1280 px (19rem, sticky);
  below that it sits under the header, in two columns while there is room; on a phone it is a card of 44 px
  rows with "Asset, dates and more" folded, after the bands. A closed finding shows no SLA countdown: the
  SLA row gives way to its closed state with the day it closed: "Marked false positive", "Risk accepted"
  (until when, or "No end date"), "Duplicate of" (a link to the original) or "Resolved". Proof of fix shows
  only while the finding is open and once it is resolved by a fix (`showsProofOfFix`).
- **Fix** (`FindingFixCard`): the one concrete action; "Remediation plan" is a link right after the
  title (it opens the Remediation tab), never at the far end of the row.
- **Proof of fix** (`FindingProofOfFix`, the same block in the finding drawer and the remediation task
  view) is one list of the ways the fix can be proven, on the shared `ProofMethodList`
  (`features/shared/components/proof-methods.tsx`):

  ```
  Proof of fix
  o Not proven yet   Critical: needs a passing retest, or the checklist signed off by someone
                     other than the resolver.
  Covered scan       Recommended  o Available
    Closes on its own when a full scan with the same tool covers the asset and no longer finds it.
  Retest             o Not available       [Import newer results] [Add check]
    Imported from a scan report: import a newer report of the same scan to re-check it, ...
  Evidence review    o Not started                                   [Open checklist]
  Reachability check o Not available
    The asset has no network address.
  ```

  - The first line is the risk tier's requirement in plain words and the overall state (Proven,
    Retest running, Not proven yet), from the server's verification plan.
  - Each row is one method: its name, a short why (or, when it is not available, the reason), and one
    state: Available, Not available, In progress, Passed or Failed, in words with an icon. Evidence
    review counts the checklist ("Not started", "In progress: 2 of 3", "Signed off").
  - The recommended method comes first; methods with nothing to do and no way to enable them come last.
  - Each method's actions sit in its row and keep their gates: Retest now and Active check
    (`findings:verify`, the server's `can_retest`), Import newer results (`findings:write`,
    `assets:write`, `assets:import`, for an imported scan report), Add check
    (`findings:retest_checks:write`), Details (the retest check and every retest, in a sheet), Open
    checklist (`ctem:verification_checklists:write`), Rescan with the Tenable.sc connector on Covered
    scan (`scans:write`), Open validation on Reachability check.
  - One primary button: the first action that moves the proof forward. None once the proof is recorded.
  - A retest that is running keeps Retest now off with its reason; a result older than the last sighting
    or reopen does not count and says so. Whoever completed the checklist is told another person must
    resolve a critical finding (the transition engine enforces it).
  - From 768 px up a row shows up to three actions at its end and folds the rest into "..."; on a
    phone the row stacks, the primary stays a button and the rest open from the shared `ActionMenu`
    (a bottom sheet when it does not fit).

- **Activity** is the summary under the properties; it opens the activity panel (`?activity=open`).
- On a phone the header starts with the way back to the list ("< Findings", or the list's name) and the
  position; the main action leads the action row.

## Type-aware parts

| Type              | Fix card                                                                                                                                                                                                                   | Overview section                                                                                    |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| SCA / container   | Upgrade _pkg_ _from_ → _to_, with a command for npm (an `overrides` block for a transitive dependency), yarn, pnpm, pip, go, cargo, gem, NuGet, Composer, Maven. Says "no fixed version yet" when the advisory lists none. | Affected package: package@version, fixed in, ecosystem, direct or transitive and its manifest, purl |
| Secret            | Revoke and rotate _service_, in four steps (revoke at the provider, reissue into a secret manager, purge history, review the access logs)                                                                                  | Exposed credential: type, service, validity, masked value, age, commits, expiry, scopes             |
| Misconfiguration  | Reconfigure _resource_: expected vs actual                                                                                                                                                                                 | Misconfigured resource: resource, policy, file, cause                                               |
| DAST              | The scanner's recommendation                                                                                                                                                                                               | Affected endpoint: method and URL, parameter; request and response in a disclosure                  |
| SAST and the rest | The recommendation plus the suggested fix code                                                                                                                                                                             | Code location: file:lines, branch and commit, the snippet, "View in repository"                     |
| Compliance / web3 | The recommendation                                                                                                                                                                                                         | Compliance control / smart contract fields                                                          |
| Pentest           | The analyst's guidance                                                                                                                                                                                                     | Markdown description, targets, and its own Pentest details tab                                      |

The fix rules live in `lib/fix-guidance.ts`, the signals in `lib/finding-signals.ts`;
both are unit-tested.

## Scanner-supplied text

Snippets, stack frames, data-flow steps and file paths come from scanner output and
are untrusted. `CodeHighlighter` and the path/message texts go through
`lib/untrusted-text.ts`: bidi and other control characters show as visible `\u{XXXX}`
escapes (a line cannot reorder what the reader sees), and a snippet over 20,000
characters is cut with "Show more" (the expanded view is capped at 70,000; Copy copies
the whole text). The Related tab shows only the groups that have data (similar,
linked, same CVE), or an empty state; the Remediation tab shows no progress header
because the finding record carries no tracked steps.

## Known gaps

- The type-specific fields are stored since #823 (columns) and #849 (the typed
  `type_details` document: a secret's 4+4 preview, fingerprint, scopes and
  rotation; a misconfiguration's policy name and cause). Findings stored before
  then show these sections from their next ingest. A secret value is never
  stored or returned: the preview has at most the first and last 4 characters.
- Upgrade commands cover the common ecosystems. An unknown ecosystem shows the
  version change without a command.
