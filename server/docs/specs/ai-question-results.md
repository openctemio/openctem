# What becomes of a question to the AI

- Status: Agreed (26 December 2026)
- Design: none. The queue: [ai-work-queue.md](ai-work-queue.md). Checks of many
  findings: [ai-check-findings.md](ai-check-findings.md)

## Problem

A person asks the AI about a finding and goes on with other work. Nobody tells them
when the answer is there, no page lists what they asked, and nobody can see whether
a colleague has already looked at an answer that differs from the finding. A
colleague who may open the finding cannot read the answer without a right named
after AI, while the client of a pentest can read one that nobody meant for them. It
is solved when a person finds all they asked in one place, is told once, and an
answer reads like the comment of a colleague: by whom, for whom, looked at by whom.

## Requirements

**The AI is a colleague**

- **R1.** Whoever may open a finding now reads what the AI wrote about it: the latest
  answer, the earlier ones and the runs on it. No other right is needed. What was
  sent to the model and what it cost needs `ai_triage:read`.
- **R2.** The client of a pentest campaign gets none of it, also on a finding
  published to them: not the answer, not a list entry, not a notice, and they
  cannot ask. For them it is a finding without AI.
- **R3.** Each question has one responsible person: who asked first. The answer, the
  list and the audit entry of its end name them, so that people read "the AI of A".
  Who joins later gets the answer too.
- **R4.** An AI is never an assignee: not of a finding, a task or a campaign, one or
  many, and the picker does not offer it. What was assigned before stays.

**One's own questions**

- **R5.** A person lists the findings they asked about in the last 30 days, one entry
  a finding: what needs a look, then what waits or runs, then the rest. Each entry
  says where the finding stands with the AI, from one table of states: waiting, on
  hold, working, no answer, differs from the scanner, differs from a person, waits
  for approval, looked, agrees, closed, cannot tell, older. The list has pages, the
  three groups with their numbers, and a search over title and place.
- **R6.** Only findings the person may open now are listed and counted. That is
  decided in the query. A finding they lost, or whose asset is hidden, is gone from
  the rows, the counts and the pages; it is not shown empty.
- **R7.** What waits says how many go before it, or why it is on hold.
- **R8.** A later try without an answer does not hide an answer that was given.

**Equal findings**

- **R9.** Equal findings of a check share one answer, given about one of them. At a
  finding of another asset the answer names no other asset: the name becomes "[this
  asset]", and a quote or a sentence that may still tell which one it was is left
  out. "Together with n others" counts what the reader may open.
- **R10.** An answer of a trial that is not judged yet is told to nobody.

**A look**

- **R11.** An answer that differs from the finding needs a look, until somebody
  decides about the finding or says "keep it as it is". One person's look counts for
  all; name and time are kept, and a second look returns the first.
- **R12.** Only a signed-in person can look: no API key and no connected application.
  A look at an answer that has been replaced is refused.
- **R13.** Nothing here changes the severity or the status, and nothing the AI wrote is
  put into a person's note.

**The notice**

- **R14.** Who asked is told in the bell when the run has ended. While it is unread, a
  further one adds to it. It names no finding and says nothing the AI wrote.
- **R15.** Nobody is told who may not open the finding any more, lost the right to
  ask or left, or when AI is off, or for their own cancellation. What cannot be read
  counts as no.

**Repeats**

- **R16.** The first press never pays for unchanged content. "Ask again" on unchanged
  content is paid at most 3 times a finding and day (UTC). Then it is refused with
  the time from which it works again. Changed content is no repeat.

## Acceptance scenarios

1. **A colleague reads** (R1, R3). A, a member, asked about a finding. B may open it
   with a role that has only `findings:read`: B reads the answer and that A asked. C
   may not open it: no answer, as for a finding the AI has never seen.
2. **The client** (R2). A finding of a campaign is published. Its client opens it and
   gets no answer, for the history and the look what a finding that does not exist
   gives, an empty list and no notice; a tester of the campaign gets them.
3. **The AI as assignee** (R4). Somebody assigns a finding to the account of an AI
   agent, one or many: refused, nothing written.
4. **My questions** (R5 to R8). 18 findings, one in each state: each has the right one
   and the right group, in rows and counts. The person loses an asset: its findings
   are gone from both.
5. **Equal findings** (R9). One answer quotes `Host: hr-db01.example.com`. A person who
   may open only the equal finding of another asset reads the reason and
   "[this asset]" on every page of the check and in its file; not that name, not
   the name the asset has today, and not how many equal findings they cannot open.
6. **An unjudged trial** (R10). Its answer is in no list and no state.
7. **Two look** (R11 to R13). A looks, then B: both read A's name and time. The finding is
   as before. An API key gets 403.
8. **Told once** (R14, R15). 40 answers while a person is away: one unread notice with
   the number and how many need a look. A person who lost the finding hears nothing.
9. **Asked again** (R16). The third paid repeat of a day is answered, the fourth is
   refused; joining a run that waits already is not a repeat.

## Permissions and isolation

- Who may do it: reading the answer and one's own list `findings:read`; looking
  `findings:write` in a session; asking `findings:write` and `ai_triage:trigger`. The
  AI triage module must be on.
- Data scope: like the finding itself, with the rights of this moment. A pentest
  finding: the campaign's team, not its client.
- Another organization: 404, and nothing in a list, count or notice.
- What could be abused, and what stops it:
  - learning about an asset from a shared answer: R9, taken out by the server, and a
    text that cannot be cleaned for sure is left out;
  - learning a title from a notice or an old list: notices have none, titles are read
    with the rights of this moment;
  - spending the budget by pressing again: R16;
  - an AI application or a key that signs answers off: R12.
- Audit: `ai_triage.answer_looked`; `ai_triage.completed` and `ai_triage.failed` name the
  responsible person (`given_by`).

## Data

- Migration: a new table `ai_answer_looks` (one row an answer) and a nullable column
  `asked_as` on `ai_triage_verdicts`. No row is rewritten and no table is scanned.
- Existing data: unchanged. For an answer from before the column, the asset's present
  name is taken out; a name it had before that is not known.
- Size: 20,000 findings and 10,000 questions in two organizations, one person with 5,000
  questions: 0.2 s for a page with its numbers (`EXPLAIN ANALYZE`, a busy machine), no
  whole table read. The place of each waiting entry is read by itself, at most 50 a page.

## Interface

- `GET /api/v1/findings/ai-triage/requests?group=&search=&page=&per_page=`: one's own questions.
  An entry has a `kind`, so that a check of many findings can be one too, and the
  answer in one line: `verdict` and `reason`, the first reason, cut at 200 characters.
- `PUT /api/v1/findings/{id}/ai-triage/look` with `{"answer_id": "..."}`, the answer that was
  read: looked, keep it as it is.
- `GET /api/v1/findings/{id}/ai-triage` has `state`, `needs_look`, `look` and `given_by`.
- `POST /api/v1/findings/{id}/ai-triage` with `again: true` can answer 429
  `AI_REPEAT_LIMIT`.

No setting is added. The pages:

- **AI work** has four tabs: Needs your look, Waiting and working, Done, and Large
  checks, which needs `ai_triage:read`. A row says the answer in words ("Should be
  Critical, not High"), never the name of a state, and the reason below. "Keep it as it
  is" is in the row. Who may ask or read AI answers has the page in the menu.
- **A finding** shows the answer to whoever may open it, in one place, at the top of
  Overview: the answer in words and one sentence, whose AI it is, who kept the finding
  as it is, and the same button. The reasons, the evidence and the scores open below.
- Asking for a false positive from an answer opens an empty form: the person writes
  the reason (R13).

## Out of scope

- A right of its own for using AI, and giving everything assigned to a person to
  their AI by itself.
- Reading a whole check of many findings with `findings:read` alone.
- Telling the assignee that somebody else's AI answered at their finding.

## Open questions

| Question | Answer |
|---|---|
| Does a person's own copy of a look exist? | No. One look counts for all (R11). |
| Does the number of a notice shrink when rights are lost? | No. It is a number of what ended; the list behind it follows the rights. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `TestAIQuestionRoutes_DB`, `TestAIRun_ReadableLikeItsFinding_DB` |
| R3 | `TestAudit_NamesWhoAsked` |
| R4 | `TestVulnerabilityService_AssigneeMustBeActiveMember`, `TestAssignablePeople` |
| R5, R7, R8 | `TestAIQuestions_States` |
| R6 | `TestAIQuestions_OnlyWhatMayBeOpened` |
| R9 | `TestForAnother`, `TestAICheck_ASharedAnswerNamesNoOtherAsset` |
| R10 | `TestAIQuestions_NothingOfAnUnjudgedTrial` |
| R11, R12, R13 | `TestAIQuestions_Look`, `TestLook_NeedsAPerson`, `TestAIQuestionRoutes_DB` |
| R14, R15 | `TestBell_WhoIsTold`, `TestBell_Silent`, `TestBell_NoAnswer`, `TestBell_OneNoticeForMany`, `TestAIQuestions_Askers`, `TestNotification_MergeWindowAndMergedURL` |
| R16 | `TestRepeats_ThreeADay`, `TestRepeats_NotReadable`, `TestAIQuestions_PaidRepeats` |
| Pages | `questions.test.tsx`, `overview-ai-triage.test.tsx`, `triage-ai-card-answer.test.tsx`, `TestInOneLine` |
| Size | `TestAIQuestions_WhatTheListReads` |
| Migration | `TestMigration_AIAnswerLooks` |
