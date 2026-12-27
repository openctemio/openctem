# Which settings an AI answer used

- Status: Draft
- Design: none. What becomes of a question:
  [ai-question-results.md](ai-question-results.md). The queue:
  [ai-work-queue.md](ai-work-queue.md)

## Problem

A person reads an AI answer that is three months old. They cannot tell which version of
the product asked, what data the model could get, or for whom it was asked: the
settings may have changed since, and the name of the person is gone with their account.
What was not stored with an answer cannot be found out afterwards. It is solved when
every new answer keeps who it was for and what it was made with.

## Requirements

- **R1.** Before a question is sent, its run keeps the id and the name of the person it
  is for: who asked first and is still waiting for it. A run nobody pressed for keeps
  none. A run that is asked again keeps what its last question used.
- **R2.** It also keeps what the question was made with, readable: version of the
  product, provider and model, the highest class of data that could be sent, and the
  kinds of value that were masked. Never a key, the address of a connection, a person's
  name, a masked term, or anything of the finding.
- **R3.** Both are stored **before** the question is sent. When they cannot be stored,
  nothing is sent and the run waits for its next try. A worker that lost its run stores
  nothing.
- **R4.** When the account of the person is deleted, the answer keeps the name. No other
  person who asked takes their place.
- **R5.** When a person's data is erased, by their organization or by themselves, the
  name becomes the label of an erased person on every answer, also when a question is
  being sent at that moment.
- **R6.** An answer from before this change says nothing about its settings, and shows
  the person who asked as it does today.
- **R7.** Where a finding shows the AI's answer, it says whose AI that answer was, not who
  asked in a newer try. When nobody asked it says "Automatic", and names the automation
  that asked to a reader who may open that automation.
- **R8.** One line below, closed until it is clicked, shows the settings of that answer.
  Without settings in the response there is no such line. The highest class of data has
  the name it has in the AI settings, with that setting's explanation on hover, focus and
  tap. The kinds that were masked read as one sentence.

## Acceptance scenarios

1. **Kept** (R1, R2). Lan asks, Minh asks too, the question is sent. The answer has
   Lan's id and name and the settings. A later answer for Minh leaves the first as it was.
2. **Cannot be stored** (R3). The database refuses: the model is not called.
3. **Lost run** (R3). A worker whose claim ended stores nothing.
4. **She leaves** (R4). Lan's account is deleted: the answer still says "Lan", not "Minh".
5. **Erased** (R5). Minh is erased by his organization, or erases himself: his answers say
   "Erased user" and no field of them holds his name. The same when the erasure
   runs while his question is being sent.
6. **Nobody asked** (R1, R2). Automatic work keeps its settings and no person.
7. **Older answer** (R6). It has no settings and shows who asked.
8. **A newer try failed** (R7, R8). Lan's answer is shown while Minh's newer try failed:
   the page says "Lan's AI" and shows the settings of Lan's answer.
9. **An automation asked** (R7). A reader with `automations:read` sees "Automatic, by
   rule Triage new". Without it, with the module turned off, or when the automation is
   gone or belongs to another organization, everybody sees "Automatic".
10. **Another organization** (isolation). It can neither write to the run nor read who
   it was for.

## Permissions and isolation

- Who may do it: reading who an answer was for needs `findings:read` and the finding, as
  today. The settings need `ai_triage:read` too, like what was sent and its cost.
- Data scope: that of the finding.
- The name of an automation needs `automations:read` and its module, like the automation
  itself. The server leaves the name and its id out; the page does not hide them.
- Another organization: 404.
- What could be abused, and what stops it: a person cannot name somebody else as the
  one an answer is for, because the server takes them from who waits; no request has a
  field for it. The digest of what was sent is never part of a response, because short
  content can be guessed from it.
- Audit: unchanged. `ai_triage.completed` and `ai_triage.failed` name the person as today.

## Data

- Migration: two nullable columns on `ai_triage_results` for the person, no row is
  rewritten. The foreign key clears the id and leaves the name; it is added without
  checking old rows and validated by a later migration. Its index holds only rows with a
  person and is built without blocking writes. The settings stand in the existing
  `metadata`.
- Existing data: unchanged (R6).
- Size: one write more for each call to a model.

## Interface

- `GET /api/v1/findings/{id}/ai-triage`, its history and one result by id: `given_by`
  with `id` and `name` (`id` is absent when the account is gone), and with
  `ai_triage:read` `settings` with `product`, `provider`, `model`, `ceiling` and `masked`.

- The same responses have `automatic: true` when nobody asked, with `rule` (`id` and `name`)
  when an automation did and the reader may open it. `given_by` stays absent: nobody asked.
- The answer on the finding's page: "Lan's AI", or "Automatic", and below it the closed line
  "What it was answered with".

No setting is added.

## Out of scope

- Checks of many findings: their questions keep the settings, but no person here; the check
  itself says who started it.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `tests/integration` `TestAnswerSettings_Kept`, `TestAnswerSettings_NobodyAsked` |
| R3 | `internal/app/aitriage` `TestAnswerSettings_StoredBeforeTheCall`, `TestAnswerSettings_NotStoredNothingSent`; `tests/integration` `TestAnswerSettings_OnlyTheClaim` |
| R4 | `tests/integration` `TestAnswerSettings_NameOutlivesAccount` |
| R5 | `tests/integration` `TestAnswerSettings_ErasedPerson`, `TestAnswerSettings_ErasedWhileSending` |
| R6 | `tests/integration` `TestAnswerSettings_OlderAnswer` |
| Permissions, isolation, interface | `internal/infra/http/routes` `TestAnswerSettings_Routes_DB`, `TestAnswerSettings_Kept` |
| R7 | `tests/integration` `TestAnswerSettings_Automatic`; `internal/infra/http/routes` `TestAnswerSettings_AutomaticRoutes_DB`; web `overview-ai-triage.test.tsx` |
| R8 | `internal/infra/http/routes` `TestAnswerSettings_Routes_DB`; web `answer-made-with.test.tsx`, `overview-ai-triage.test.tsx` |
| Migration | `tests/integration` `TestMigration_AIAnswerSettings` |
