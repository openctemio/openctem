# Reviewer and assignee

- Status: Draft
- Design: none. Statuses: [finding-status-lifecycle.md](../architecture/finding-status-lifecycle.md)

## Problem

A finding names one person, the assignee, who fixes it. Nobody is named as the one who decides whether it is real and
whether the fix holds. So a new finding waits for everybody, a reported fix waits for everybody, and no list answers "what
do I have to check". Solved when a finding names both people, says whose turn it is, and a person or their AI can ask for
exactly that.

## Requirements

**Two people**

- **R1.** A finding has a **reviewer**, a member or nobody, beside the **assignee**. `assigned_to` stays the assignee, with the rights
  it has today. The upgrade fills no reviewer and moves nobody.
- **R2.** Being reviewer gives no access and no right. The person is an active member, not a service account or an AI agent,
  holds `findings:verify` and can already open the finding; being its assignee does not count for that.
- **R3.** Taking a free place needs `findings:verify`. Giving it to somebody else, or taking it from somebody, needs
  `findings:assign` as well. Anybody may let go of their own place.
- **R4.** The place of somebody who is no longer an active member, may no longer verify, or can no longer open the finding is
  free to take. Their name stays until then, marked as not able to check.
- **R5.** The place is a responsibility, not a lock: whoever may decide today still may. When the place is empty, the first
  decision of a person who holds `findings:verify` fills it. A decision is: confirmed; false positive, accepted risk or duplicate,
  asked for or made; the answer of an AI accepted or refused; fix accepted or rejected; "Keep open". Starting work, reporting a
  fix, a comment, a new severity or a
  look at an AI answer is none. Nothing the platform does by itself fills it.
  Neither does what a person's application or API key decides by a standing permission: it is the person's decision (R17), but
  nobody looked at this finding. A press by the person for this finding counts as looking, and fills it.
- **R6.** A reviewer who is also the assignee is allowed. The rule about checking one's own fix stays as it is
  ([fix-verified-by-another-person.md](fix-verified-by-another-person.md)).
- **R7.** A pentest finding has its tester and reviewer in the campaign. It gets no second pair: setting a reviewer is refused
  with that reason, so the word means one thing on one finding.

**Whose turn**

- **R8.** The turn is computed, never stored or set. The first row that matches counts:

| # | The finding | `turn` |
|---|---|---|
| 1 | is closed, a draft, or its asset is out of scope | none |
| 2 | has a status request waiting for a decision | `approver` |
| 3 | is new or in review | `check` |
| 4 | is confirmed or in progress | `fix` |
| 5 | has a reported fix, and a retest is waiting or running within its time | `platform` |
| 6 | has a reported fix | `check` |

- **R9.** These do not change the turn: a comment, a question to an AI, a request for another severity, a finding held because its
  target throttled the scan, a proposal to close it, and "Keep open". An asset that only must not be scanned is in scope here.

**AI**

- **R10.** The reviewer may let an AI do the checking: the built-in one or an agent they connected. It is shown under the reviewer
  as "AI of <person>", never as a person of its own. The decision and the responsibility stay with the person.
- **R11.** Asking an AI takes nothing: the place stays free, for one finding or many, the built-in AI or an outside agent, a person,
  an automation or automatic triage. While the AI of a person works on a free finding, the place shows "AI of <person>", and
  somebody else who asks joins that question instead of paying for a second one ([ai-work-queue.md](ai-work-queue.md) R8). The
  place is filled when a person decides, by R5. Accepting or refusing the answer is such a decision.

**Lists, many at once, history**

- **R12.** The list, its filter language, the API and `list_findings` of the MCP server filter by reviewer (me, nobody, a person)
  and
  by turn. Every row and `get_finding` say both. No list changes its default filter, its order or its columns by itself.
  An answer of the MCP server names nobody: of the reviewer and of who triaged it says `me`, `somebody else` or `nobody`,
  never a name or an id. The person sees the names on the finding's page.
- **R13.** One act takes, gives or frees the place of up to 10,000 findings: up to 1,000 chosen ones in one request, or all that match a
  filter, which runs in the background above 1,000. Chosen ones count like an assignment: more than 500 in one request need
  `operator_approved: true`, and they use the organization's hourly limit of changes to many findings. Findings that do
  not allow it are left out and counted with a reason. The new reviewer gets one notice for the whole act, none for their own.
- **R14.** Two people who take one finding at the same time: one gets it, the other reads who has it. In a bulk act it is left out.
- **R15.** Every change is on the timeline and in the audit log: who, when, before, after, and why the platform filled it (the first
  decision). Entries about the assignee are not renamed.
- **R16.** When two findings become one, the one that stays keeps its reviewer, else it takes the other's.

**What was decided, reported and checked**

- **R17.** A finding says its **last triage decision**: who, when, what, and "AI of <person>" where an AI made it for them. A
  triage decision is: confirmed; false positive, accepted risk or duplicate, asked for or made; the answer of an AI accepted or
  refused; "Keep open". It can be another person than the reviewer (R5). The list filters by who made it.
  A finding whose status is New has none: a decision that was taken back is told by the timeline only, until somebody decides again.
- **R18.** A finding says its **last reported fix**: who, when, their note, and two optional facts the person may add: the version
  or
  commit (the reference the action takes today, which is dropped), and the environment it is fixed in. Text, up to 200 characters
  each, shown as text.
- **R19.** A finding says how many retests found it still there.
- **R20.** An administrator may map the reviewer to a person field of the connected tracker. It is off until then and goes one way,
  from here to the tracker: a change in the tracker never changes the reviewer here.
- **R21.** A finding says its **last change** (`last_change`, in the list and on the finding): when, who, the type of the
  timeline entry, and the status or severity before and after. It comes from the timeline, not from `updated_at`, which every
  rescan and background job writes. A first record, a sighting, a look at evidence, a passed deadline and an AI request
  without an answer are no change. A campaign finding has none, and a finding whose timeline holds no change has none
  (never "nobody changed it").

## Acceptance scenarios

1. **Upgrade** (R1): given findings with an assignee, then after the upgrade each has the same assignee, the same rights, and no
   reviewer.
2. **Take and let go** (R3): a member with `findings:verify` takes a free finding, then lets go: both answer 200, two entries on the
   timeline, two in the audit log.
3. **A Remediation lead** (R3): holds `findings:assign` but not `findings:verify`: taking, giving and freeing answer 403, nothing changes.
4. **From somebody** (R3, R14): a member with `findings:verify` only takes a finding somebody has: 409 `REVIEWER_TAKEN` with the
   name. With
   `findings:assign` too, and saying so, it moves.
5. **Not able** (R2): the person given cannot open the finding, may not verify, left, or is an AI agent: 400 with one sentence that
   does not say which.
6. **No access through the place** (R2): the reviewer loses the asset: the finding answers 404 to them, is in none of their lists or
   counts, and another person can take it with `findings:verify` alone (R4).
7. **First decision** (R5): somebody with `findings:verify` confirms a new finding without a reviewer: they are the reviewer.
   Somebody
   without it confirms: still nobody. A second person rejects the fix: the reviewer stays.
8. **The turns** (R8): new: check. Confirmed: fix. A false positive is asked for: approver; refused: fix again. Fix reported: check;
   with a running retest: platform; the retest passed its time without an answer: check. Closed: none. Asset out of scope: none;
   back
   in scope: as before.
9. **What does not turn** (R9): a confirmed finding with an open proposal to close it, then "Keep open": fix, all the time.
10. **AI of a person** (R5, R10, R11): A holds `findings:verify` and asks the AI about 13,000 free findings: all stay free, those it
    works on show "AI of A", and B can take any of them. A accepts one answer: A is the reviewer of that finding only. An outside
    agent of A comments on a finding: still free; A confirms the finding: A is the reviewer. An automation asks: nobody.
    A's application confirms by a standing permission: A triaged, through the application, and the place is free. A presses for the
    change it prepared: A is the reviewer.
11. **An agent asks what to check** (R12): through MCP, `reviewer: me, turn: check` gives the rows of the web list with the same
    filter,
    and nothing the person cannot open.
12. **5,000 at once** (R13): of 5,000 matching findings 10 are outside the new reviewer's data: 4,990 change, 10 are counted with
    the
    reason, one notice, one timeline entry and one audit entry for each changed finding.
13. **At the same time** (R14): two take one finding: one 200, one 409, one reviewer.
14. **Merged** (R16): only the duplicate has a reviewer: the finding that stays has them.
15. **Who triaged** (R17): A is the reviewer, B confirms, and later B's AI refuses a false positive for B: the last decision is
    B's, with
    "AI of B"; the reviewer is still A. The filter for B lists the finding, the filter for A does not.
16. **Reported fix** (R18): reported with a version, rejected, reported again without: the second report stands, without a version.
17. **One way** (R20): mapped, the reviewer changes here: the field of the ticket changes. The field changes in the ticket: nothing
    changes here. Not mapped: nothing is sent.
18. **Another organization** (all): its finding, its person or its reviewer: 404 or nothing, in every read, write and count.

## Permissions and isolation

- Reading both: `findings:read`, for findings the person can open. Changing: R3; many at once needs `findings:bulk_update` too.
- Another organization, or a finding outside one's data: 404. No right: 403.
- What could be abused, and what stops it:
  - choosing a friend, or oneself, to check one's own fix: R3, and the rule named in R6;
  - using the place to see more: R2. No visibility rule reads the column; a test pins that;
  - learning about somebody's access from a refusal: scenario 5, one sentence for all cases;
  - taking thousands of findings by pressing the AI: asking takes nothing (R11);
  - an agent with more rights than its person: it acts with the person's rights of that moment, and its name is on the entry.
- Audit: `finding.reviewer_set`, `finding.reviewer_cleared`.

## Data

- Migration: three empty columns on `findings` (`reviewer_id`, `reviewer_at`, `reviewer_by`; keys to `users`, set to empty when the
  account goes, checked without blocking) and one index for findings with a reviewer, built without blocking. No row is written.
  Undo: drop them.
- The turn: no column. A page reads waiting requests and retests for its own rows only.
- The last decision and the last reported fix are read from the timeline, for the rows of a page only, so they also stand for what
  was decided before the upgrade. The version and the environment are kept with the timeline entry of the report. Failed retests are
  counted from the retests. No columns.
- Measured on 450,000 findings before and after: the default list and its count, and each new filter. The default list gets no
  slower.
- Known figure for the turn, on the same data: the default list and its count stay at about 0.1 s, reading the turn of a page takes
  2 to 3 ms, and the filters answer in 0.1 to 0.3 s. The exception is `turn=platform`: its first page takes 0.7 to 0.8 s when only
  a few findings match, while its count takes 0.03 s. Accepted; an index for it is not added.
- The CSV export gets each new column after the last one, so a script that reads by position keeps working.

## Interface

| | |
|---|---|
| Finding | `reviewer` (`id`, `name`, `avatar_url`, `since`, `set_by`, `able`) or absent, `reviewer_ai` (`id`, `name`) or absent; `turn`: `check`, `fix`, `approver`, `platform` or `none` |
| | `triaged_by` (`id`, `name`), `triaged_at`, `triage_decision`, `triage_via` (the AI), or none of them |
| | `fix_reported_by`, `fix_reported_at`, `fix_note`, `fix_reference` (version or commit), `fix_environment`, or none of them; `failed_checks` |
| Filters | `reviewer=me` or `nobody`, `reviewer_id=<uuid,...>`, `turn=check,fix,approver,platform`, `triaged_by=me`, `triaged_by_id=<uuid,...>` |
| MCP | `reviewer` (me, nobody, a person's id), `turn`, `triaged_by` (me, a person's id) |
| One | `PUT /findings/{id}/reviewer` `{"user_id", "replace"}`, `DELETE /findings/{id}/reviewer` |
| Who can be chosen | `GET /findings/{id}/possible-reviewers?q=` |
| Many | `POST /findings/bulk/reviewer` (at most 1,000 ids, 400 `BULK_REVIEWER_TOO_LARGE` with `details.max`; more than 500 need `operator_approved: true`), `POST /findings/bulk/by-filter/reviewer` |

`replace` says that a place somebody has is taken on purpose.

## On the finding

- **People** (who is concerned now): the reviewer first ("Nobody yet" without one; a campaign finding has no reviewer), then
  the assignee, the watchers and the asset's owners.
- **Who did what** (the steps that happened, read only): a row per step, with the person, then what came of it and the date; the
  full time on hover. No step, no group. "View history" opens the finding's history. Rows: Triage, Fix reported, Retest (the one
  that waits, else the last finished one), Approval (who approved, and who asked). On a phone only the latest step shows until
  "All steps" is pressed.
- Who closed it is on the closed line, not repeated in the group: a person, or why the platform did (a retest, a covering scan,
  its source, a VEX statement, an import), a tracker login, or "Nobody recorded who". It also says when the person who reported
  the fix closed it.
- A step before the finding was last reopened is not shown. A campaign finding has none of these rows.
- A person is always named with the AI that did it for them ("Le Ha, via Claude"); a person whose account is gone reads "Former
  member", or the recorded name where the timeline kept one. No id and no e-mail address is written in a name's place; timeline
  and comment answers carry no address at all, and a name that is an address is shown as its first part.
- The names come with the finding, so only somebody who may open it reads them.
- The turn line names the reviewer while the finding waits for their check.

## Out of scope

- Waiting for information, with who is asked: a later step. It becomes one more value of `turn`, with `waiting_on`, so a client
  must accept a value it
  does not know.
- The environment of a finding (its asset has one), a second person who reviews (the approver stands in
  the request) and a second priority.
- The assignee who is known only in a ticket system, comments of developers in the list.
- Sharing free findings out automatically, moving today's assignees to the checking side, figures for each side, and notices when
  the turn changes.
- The pages for choosing a reviewer and for the reported fix. They follow in a later web change.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

- Last change (R21): `internal/infra/postgres/finding_last_change_db_test.go`,
  `internal/infra/http/handler/finding_last_change_db_test.go`, `pkg/domain/vulnerability/finding_last_change_test.go`.
- Who did what, per step, reopen, closer, AI, other organization and campaign, one statement for a page:
  `internal/infra/postgres/finding_who_did_db_test.go`; data scope: `internal/infra/http/routes/finding_who_did_route_db_test.go`;
  no address: `tests/unit/finding_activity_service_test.go`, `pkg/domain/vulnerability/person_name_test.go`,
  `internal/infra/http/handler/finding_retest_names_test.go`; the page: `web/src/features/findings/components/detail/__tests__/`.
- Whose turn (R8, R9, R12; scenarios 8, 9, 11, 18): `internal/infra/http/routes/finding_turn_db_test.go`,
  `internal/infra/http/handler/mcp_finding_turn_db_test.go`.
- One notice for one act, for assigning too (R13): `internal/infra/http/routes/bulk_assign_one_notice_db_test.go`.
- Then the reviewer and the last decision (R1 to R7, R10, R11, R13 to R17), then the reported fix, the failed checks and the tracker
  (R18 to R20).
