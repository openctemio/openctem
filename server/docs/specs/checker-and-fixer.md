# Checker and fixer

- Status: Draft
- Design: none. Statuses: [finding-status-lifecycle.md](../architecture/finding-status-lifecycle.md)

## Problem

A finding names one person, the assignee, who fixes it. Nobody is named as the one who decides whether it is real and
whether the fix holds. So a new finding waits for everybody, a reported fix waits for everybody, and no list answers "what
do I have to check". Solved when a finding names both people, says whose turn it is, and a person or their AI can ask for
exactly that.

## Requirements

**Two people**

- **R1.** A finding has a **checker**, a member or nobody, beside the **fixer**. `assigned_to` stays the fixer, with the rights
  it has today. The upgrade fills no checker and moves nobody.
- **R2.** Being checker gives no access and no right. The person is an active member, not a service account or an AI agent,
  holds `findings:verify` and can already open the finding; being its assignee does not count for that.
- **R3.** Taking a free place needs `findings:verify`. Giving it to somebody else, or taking it from somebody, needs
  `findings:assign` as well. Anybody may let go of their own place.
- **R4.** The place of somebody who is no longer an active member, may no longer verify, or can no longer open the finding is
  free to take. Their name stays until then, marked as not able to check.
- **R5.** The place is a responsibility, not a lock: whoever may decide today still may. When the place is empty, the first
  decision of a person who holds `findings:verify` fills it. A decision is: confirmed; false positive, accepted risk or duplicate,
  asked for or made; the answer of an AI accepted or refused; fix accepted or rejected; "Keep open". Starting work, reporting a fix, a comment, a new severity or a
  look at an AI answer is none. Nothing the platform does by itself fills it.
- **R6.** A checker who is also the fixer is allowed. The rule about checking one's own fix stays as it is
  ([fix-verified-by-another-person.md](fix-verified-by-another-person.md)).
- **R7.** A pentest finding has its tester and reviewer in the campaign. It gets no second pair: setting a checker is refused
  with that reason.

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

- **R10.** The checker may let an AI do the checking: the built-in one or an agent they connected. It is shown under the checker
  as "AI of <person>", never as a person of its own. The decision and the responsibility stay with the person.
- **R11.** Asking an AI takes nothing: the place stays free, for one finding or many, the built-in AI or an outside agent, a person,
  an automation or automatic triage. While the AI of a person works on a free finding, the place shows "AI of <person>", and
  somebody else who asks joins that question instead of paying for a second one ([ai-work-queue.md](ai-work-queue.md) R8). The
  place is filled when a person decides, by R5. Accepting or refusing the answer is such a decision.

**Lists, many at once, history**

- **R12.** The list, its filter language, the API and `list_findings` of the MCP server filter by checker (me, nobody, a person) and
  by turn. Every row and `get_finding` say both. No list changes its default filter, its order or its columns by itself.
- **R13.** One act takes, gives or frees the place of up to 10,000 findings: chosen ones, or all that match a filter. Findings that do
  not allow it are left out and counted with a reason. The new checker gets one notice for the whole act, none for their own.
- **R14.** Two people who take one finding at the same time: one gets it, the other reads who has it. In a bulk act it is left out.
- **R15.** Every change is on the timeline and in the audit log: who, when, before, after, and why the platform filled it (the first
  decision). Entries about the assignee are not renamed.
- **R16.** When two findings become one, the one that stays keeps its checker, else it takes the other's.

## Acceptance scenarios

1. **Upgrade** (R1): given findings with an assignee, then after the upgrade each has the same assignee, the same rights, and no
   checker.
2. **Take and let go** (R3): a member with `findings:verify` takes a free finding, then lets go: both answer 200, two entries on the
   timeline, two in the audit log.
3. **A Fix lead** (R3): holds `findings:assign` but not `findings:verify`: taking, giving and freeing answer 403, nothing changes.
4. **From somebody** (R3, R14): a member with `findings:verify` only takes a finding somebody has: 409 `CHECKER_TAKEN` with the name. With
   `findings:assign` too, and saying so, it moves.
5. **Not able** (R2): the person given cannot open the finding, may not verify, left, or is an AI agent: 400 with one sentence that
   does not say which.
6. **No access through the place** (R2): the checker loses the asset: the finding answers 404 to them, is in none of their lists or
   counts, and another person can take it with `findings:verify` alone (R4).
7. **First decision** (R5): somebody with `findings:verify` confirms a new finding without a checker: they are the checker. Somebody
   without it confirms: still nobody. A second person rejects the fix: the checker stays.
8. **The turns** (R8): new: check. Confirmed: fix. A false positive is asked for: approver; refused: fix again. Fix reported: check;
   with a running retest: platform; the retest passed its time without an answer: check. Closed: none. Asset out of scope: none; back
   in scope: as before.
9. **What does not turn** (R9): a confirmed finding with an open proposal to close it, then "Keep open": fix, all the time.
10. **AI of a person** (R5, R10, R11): A holds `findings:verify` and asks the AI about 13,000 free findings: all stay free, those it
    works on show "AI of A", and B can take any of them. A accepts one answer: A is the checker of that finding only. An outside
    agent of A comments on a finding: still free; A confirms the finding: A is the checker. An automation asks: nobody.
11. **An agent asks what to check** (R12): through MCP, `checker: me, turn: check` gives the rows of the web list with the same filter,
    and nothing the person cannot open.
12. **5,000 at once** (R13): of 5,000 matching findings 10 are outside the new checker's data: 4,990 change, 10 are counted with the
    reason, one notice, one timeline entry and one audit entry for each changed finding.
13. **At the same time** (R14): two take one finding: one 200, one 409, one checker.
14. **Merged** (R16): only the duplicate has a checker: the finding that stays has them.
15. **Another organization** (all): its finding, its person or its checker: 404 or nothing, in every read, write and count.

## Permissions and isolation

- Reading both: `findings:read`, for findings the person can open. Changing: R3; many at once needs `findings:bulk_update` too.
- Another organization, or a finding outside one's data: 404. No right: 403.
- What could be abused, and what stops it:
  - choosing a friend, or oneself, to check one's own fix: R3, and the rule named in R6;
  - using the place to see more: R2. No visibility rule reads the column; a test pins that;
  - learning about somebody's access from a refusal: scenario 5, one sentence for all cases;
  - taking thousands of findings by pressing the AI: asking takes nothing (R11);
  - an agent with more rights than its person: it acts with the person's rights of that moment, and its name is on the entry.
- Audit: `finding.checker_set`, `finding.checker_cleared`.

## Data

- Migration: three empty columns on `findings` (`checker_id`, `checker_at`, `checker_by`; keys to `users`, set to empty when the
  account goes, checked without blocking) and one index for findings with a checker, built without blocking. No row is written.
  Undo: drop them.
- The turn: no column. A page reads waiting requests and retests for its own rows only.
- Measured on 450,000 findings before and after: the default list and its count, and each new filter. The default list gets no slower.

## Interface

| | |
|---|---|
| Finding | `checker` (`id`, `name`, `avatar_url`, `since`, `set_by`, `able`, `ai`) or null; `turn` or null |
| Filters | `checker=me` or `nobody`, `checker_id=<uuid,...>`, `turn=check,fix,approver,platform` |
| MCP | `checker` (me, nobody, a person's id), `turn` |
| One | `PUT /findings/{id}/checker` `{"user_id", "replace"}`, `DELETE /findings/{id}/checker` |
| Who can be chosen | `GET /findings/{id}/possible-checkers?q=` |
| Many | `POST /findings/bulk/checker`, `POST /findings/bulk/by-filter/checker` |

`replace` says that a place somebody has is taken on purpose.

## Out of scope

- The fixer who is known only in a ticket system, a ticket that waits for information, comments of developers in the list.
- Sharing free findings out automatically, moving today's assignees to the checking side, figures for each side, and notices when
  the turn changes.
- The pages. They follow in the web change.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

Filled in with the pull requests: whose turn (R8, R9, R12), then the checker (the rest).
