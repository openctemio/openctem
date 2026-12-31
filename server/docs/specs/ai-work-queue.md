# AI work queue

- Status: Agreed (23 December 2026)
- Design: none. How a model connection is protected today: [ai-triage.md](../architecture/ai-triage.md), "Capacity"

## Problem

Many people press AI triage at the same time, or an import starts hundreds of
analyses, and a model answers only a few questions at once. The model is
protected already: a run without a free place waits. What waits has no order.
A person behind an import waits for all of it, nobody can see where they stand
or take a request back, and the eleventh request in a minute is refused. It is
solved when 30 people who press together all get their answer, when 300
automatic analyses do not keep one person waiting for more than a few of them,
and when a person knows where their request stands.

## Requirements

**One queue, in Postgres**

- **R1.** The waiting rows are the queue. No second store holds an entry that
  the rows do not, and nothing that was accepted is lost when a server, Redis or
  the whole installation restarts.
- **R2.** Every run is claimed by one worker. A run whose worker died goes back
  to the queue within 2 minutes, up to 3 times, then it fails and says so. A
  finding that breaks the call every time never holds up the others.
- **R3.** A run that was accepted before the upgrade ends like any other: run
  once, not twice, and not lost.

**Order**

- **R4.** Four lanes, first to last: a person waiting for an answer on the
  screen (assistant, explanation), one press of AI triage, several findings
  chosen at once, automatic. A person waiting gets no row in the table. With
  three places or more one is kept free for them; with one or two they have the
  first claim on the next place that becomes free, before any run. They wait up
  to 30 seconds and see "Waiting for the AI"; then the AI is busy.
- **R5.** Every fifth run started on a connection comes from the lowest lane that
  has waited longest, so no lane is forgotten.
- **R6.** Inside a lane, organizations that share the connection take turns, then
  the people of an organization. Of one person, the oldest first. A person who
  chose 100 findings is one person.
- **R22.** Connections take turns too. Each server starts one run for each connection
  with work, then the next round, and goes on after the connection served last.
  A connection that is paused, has no free place or no work costs the others no
  turn. When every worker of a server is busy its round stops there: a worker
  that gets free goes to the connection whose turn it is, not to one further on.
  R4 to R6 decide which run of a connection it is.
- **R7.** At most 100 waiting per person and 1,000 per organization. What passes
  the limit is refused with the number and the limit; of a selection, nothing is
  queued unless all of it fits. The refusal at 10 requests a minute goes.
  Automatic runs count for the organization, not for a person. A finding that
  automatic triage covers and that finds no room stays marked, and a later round
  queues it when there is room, highest severity first, then oldest. A mark ends
  only when the finding was analysed or automatic triage no longer covers it (the
  policy, the finding's state). While the finding's asset is out of scope, its mark waits and takes no room
  from the others. Administrators see how many are marked.

**One finding, one run**

- **R8.** While a run of a finding waits or runs, a person who asks for the same
  finding joins it. The run moves to the highest lane of the people who wait for
  it. Each gets the result and their own notice.
- **R9.** When the content sent and the model have not changed since the last
  completed result, a press shows that result at once, with its date and "Run
  again" (at most 3 times a finding and day,
  [ai-question-results.md](ai-question-results.md) R16). Nothing is sent. Changed means: any field of the prompt, the masking
  policy, the data class, the model or the version of the prompt.

**Checked again before the call**

- **R10.** Right before the call, against the state of that moment: the module, the
  use case and the organization's consent, the monthly budget, the TLP limit and
  the campaign's own switch, masking and data class, the finding itself, and for
  each person who asked, that they are still an active member with the
  permission and may still open the finding.
- **R11.** A person who fails their check is taken off the run and told only that it
  ended. The run goes on when somebody else still waits for it. With nobody
  left, nothing is sent.
- **R20.** The same rights are read again right before the result is used. When
  nobody who asked has them any more, the result is stored as a suggestion:
  nothing is lost and nothing is applied, no request is filed. What the result
  may do on its own is bounded by the person's rights and by the agent's role,
  whichever allows less.
- **R12.** A run is bound to the connection it was accepted for: provider, address,
  and whether real data may be sent to it. When an administrator changes one of
  these, the waiting runs are checked against the new connection. They go on
  only when it gets no more than the one before: real data that was allowed for
  the old connection is never sent to the new one because of an old request.

**Taking back, waiting, ending**

- **R13.** A person can cancel their own request while it waits. A run other people
  joined goes on for them. Administrators of the organization can cancel any
  waiting run of it. A run that started is not canceled: it is paid already.
- **R14.** A run waits at most 24 hours. Used-up budget, a paused queue and a
  provider that is away are reasons to wait, shown as such, not failures.
  A run whose own call ended that way is tried again behind the others, later
  each time (30 seconds more, up to 2 minutes): the provider can fail on this
  one finding, and must stay free for the rest. When it fails on it
  again by an error of its server although it answered others in between, it is this
  finding: that costs a try and holds nobody up, and after three such tries the run ends
  with that reason. An outage costs no try.
- **R15.** An administrator of the organization can pause and continue its AI work;
  a platform administrator that of the platform's connection. People who wait
  for an answer on the screen are told; they are not queued.
- **R16.** The number of places is the most a connection gets. After an answer that
  came too late or a refusal for overload, half of it is used, at least one. A late
  answer alone, while the others come in time, is about its question and changes nothing. After
  20 answers in a row without either, one more, up to the number.

**What people see**

- **R17.** The state of a request says: waiting or running, how many runs of the
  person's own organization go before it, a rough time once 5 answers of that
  connection are known, and the reason when the queue stands still. The number
  counts runs, never whose they are or of what. On the platform's connection
  the time comes in steps: 1, 2, 5, 10, 20, 30 and 60 minutes (or longer). With
  nobody of their own before them there is no number, never "0 before you": the
  text is "The AI is busy. About 10 minutes." The time is an estimate that is
  rather too long than too short. What waits in an earlier lane counts, also
  when it is put off for a while. Counting stops at about 100 runs; beyond that
  the estimate takes the most that can wait.
- **R21.** What several organizations do on the platform's connection (counts, places in
  use, times) is shown to the platform administrator only. A member and an
  administrator of an organization see their own organization's work, that the
  connection is busy, away or paused, and the time in steps.
- **R18.** Administrators see for each connection: waiting and running for each
  lane, the longest wait, the places used now and at most.
- **R23.** A finding's page says what the server knows about its open run: waiting,
  working or on hold, with the place, the rough time and the reason of R17, since
  when, and taking the request back while it waits. The server tells the page at
  every change of the run, also when it goes back to the queue. The message says
  only that something changed about that finding; the page reads it through its
  normal route, and reads again every 30 seconds while a run is open.
- **R19.** Figures for monitoring: waiting, running and longest wait for each lane,
  runs ended by outcome, places used. No organization or person in a label.

## Acceptance scenarios

A fake model that answers a fixed number at once and a clock that can be moved;
two API replicas on one database.

1. **Thirty people, a small model** (R1, R4): 30 people press within 2 minutes and
   the model answers 2 at once, 20 seconds each. Nobody waits more than about 3
   minutes. 30 answers, never more than 2 calls at once, 30
   calls.
2. **The same, a cloud model** (R4): 20 at once and a limit of 20 calls a
   minute. 30 answers, the last within 2 minutes.
3. **An import and five people** (R4, R5): 300 automatic runs wait, 5 people press.
   Nobody waits for more than 3 automatic runs; all 305 are answered.
4. **One chooses 100, ten press one** (R6): the ten are answered before the 20th
   of the hundred.
5. **A hundred people** (R4, R6): 100 press within 5 minutes, 4 at once. 100
   answers.
6. **Two organizations on the platform's connection** (R6): A has 200 waiting, B
   presses once. B is the next or the one after.
7. **Restart** (R1, R2): Redis is emptied and both replicas are stopped while 10 wait
   and 2 run. All 12 end, the 10 with one call each.
8. **Upgrade** (R3): rows and queue entries as the version before wrote them; each
   finding gets one call.
9. **A finding that breaks the call** (R2): it fails after 3 tries and the runs
   behind it are answered.
10. **Joining** (R8, R11): B presses while A's run waits. One call, both get the
    result. The same, but B loses the finding from their data scope before the
    call: A gets the result; B's request ends, and B gets neither result nor
    title.
11. **All rights gone** (R10, R11): A is offboarded while waiting. No call.
12. **Policy changed while waiting** (R10): consent turned off, the campaign set to
    TLP:RED, the budget used up. No call for the first two, with the reason; the
    third waits and goes on when there is budget.
13. **Another connection** (R12): real data was allowed for an own server; while 5
    wait, the administrator moves to a cloud provider. No unmasked value reaches
    it.
14. **Nothing changed** (R9): a second press makes no call and shows the date. After
    a new severity, or another model, it makes one. "Run again" always does.
15. **No room for automatic runs** (R7): an import brings 1,500 findings that
    automatic triage covers. 1,000 wait, 500 are marked; as runs end the marked
    ones follow, and all 1,500 are analysed once. Automatic triage is turned off
    meanwhile: the rest of the marks ends without a call.
16. **Limits** (R7): the 101st of a person is refused with the numbers. A choice of
    50 with 60 waiting is refused whole. Another person still gets in, and
    automatic runs do not use up a person's 100.
17. **Cancel** (R13): own waiting request, yes. Another person's: 404, for a member.
    A run that started: 409.
18. **Isolation** (R13, R17, R21): organization B gets 404 for every read and cancel of
    A's run. A's work on a shared connection changes no field of what B sees
    except the time in steps. A's pause, cancel, order and limits leave B's
    waiting and running work as it is.
19. **Away, then back** (R14, R15): the provider answers 503 for 10 minutes. Nothing
    fails, one call tries at a time, then all are answered.
20. **Too many places set** (R16): 10 places on a model that answers 2. After the
    first late answers no more than 2 or 3 calls run at once, and all 30 are
    answered.
21. **A day passes** (R14): a run that waited 24 hours ends with that reason.
22. **Findings the provider fails on** (R14): of 500 requests 10 get an error of the provider's server
    each time. Each of the 10 ends as failed after four calls, with its reason; the others are answered,
    in less than twice the time it takes without the 10. A request refused as overload each time keeps
    waiting behind the others and loses no try.
23. **Away for half an hour, 50 waiting** (R14): once the provider is back and the connection's
    wait of at most 5 minutes is over, all are answered within 2 minutes and the time of their calls.
24. **Several connections** (R22): two connections with 60 waiting runs and 100 places
    each keep every worker busy, half each. A run on a third one starts with the
    first worker that gets free.
25. **No turn is lost** (R22): of four connections one is paused and one has no free
    place. The other two take turns without a gap. When the one served last has no
    work any more, the next one follows.

## Permissions and isolation

- Who may do it: as today, `ai_triage:trigger` with `findings:write`; several at
  once also `findings:bulk_update`. Reading a state: whoever may open the finding. Pause,
  cancel of others and the figures: owner or administrator with
  `settings:read` or `settings:write`. The platform's connection: a platform
  administrator, in the console.
- Data scope: a request, a join, a read and a cancel need the finding in scope, by
  the guard of `/findings/{id}`. Out of scope is 404.
- Another organization: 404.
- What could be abused, and what stops it:
  | Threat | Control |
  |---|---|
  | One person fills the queue | 100 per person; turns by person; the monthly budget |
  | One organization fills the platform's connection | 1,000 per organization; turns by organization |
  | "Place in line" shows another person's work | A number only; no name, finding, asset or organization. It counts the person's own organization; on a shared connection the time comes in steps |
  | An organization measures another one's use of the platform's connection | No count of a shared connection leaves the console (R21). A person who waits notices that it is busy; the steps say no more than that |
  | A joined run gives a result to someone who may not see the finding | The join and the check before the call use each person's own rights, and the result is read through the finding's normal route. The notice carries no result |
  | A stored result (R9) shows more than a new one would | It is the finding's own last result, read under the same rights as today |
  | Real data goes to another model after a change of connection | R12: the run keeps what was allowed when it was accepted; the stricter of the two applies |
  | A cancel or a pause hides an attack or keeps the AI off | Both are audited; pause tells owners and administrators |
  | A member keeps pressing "Run again" to use up the budget | It counts for the 100, the turns and the budget; as today |
- Audit: requested, joined, canceled (by whom), paused and continued, ended with
  reason. Never the prompt or the answer.

## Data

- Migration: columns on `ai_triage_results`: `lane`, `connection`, `due_at`,
  `claimed_until`, `claims`, `failed_claims`, `wait_reason`. New tables:
  `ai_triage_waiters` (who waits for a run, deleted with the run or the
  person), `ai_triage_marks` (automatic findings without room),
  `ai_queue_pauses`, and the turns (`ai_queue_connections`,
  `ai_queue_turns`). The new columns are nullable or have a constant default,
  so no table is rewritten. Three partial indexes. No migration ends or changes
  a stored row. What identifies the content sent (R9) is a hash in the
  result's metadata.
- The claim goes from one organization of a lane to the next in the index, before it
  takes the connection's lock; under the lock it reads the turns, the pauses
  and the chosen organization's runs again. It never reads the whole queue.
- Two waiting rows of one finding can exist from before (two requests in the
  same moment). The claim deals with it: it locks the finding's waiting and
  running rows, runs the oldest and joins the people of the others to it. When
  that code has shipped, a later release adds the partial unique index on
  (organization, finding) for rows that wait or run, built only when no such pair
  is left; until then the request takes a lock per finding.
- Existing data: no row is changed by a migration. A waiting row without a lane is
  read as the lane of its type, and its person is `requested_by`.
- Size: at most 1,000 waiting per organization. The claim reads waiting rows of
  one connection only; measured with 50,000 finished and 50,000 waiting rows over
  50 organizations, goal under 20 ms, and again with 4 replicas.
- A run keeps the whole identity of its connection (kind, provider, address, and the
  mark of an internal platform model), and compares all of it. The platform's
  address is never stored with a run: an organization could read it there. A
  client that finds the connection changed right before the call sends nothing;
  the run is prepared again with the settings of that moment, which costs no
  try and is no failure of the provider.
- How it runs: a replica looks for work when one of its runs ends, when it
  accepts a request, and every 2 seconds for what the others accepted. It claims with `FOR UPDATE SKIP LOCKED`, only as many as there are free
  places. Places stay leases in Redis as they are.
- What still sits in the old job queue: its tasks are read once more by the new
  version and only wake the queue; the row decides. No row, or a row that is
  not waiting: the task ends.

## Interface

- `POST /findings/{id}/ai-triage`: as today, plus `again: true`. Answers 202 with
  the run, `joined`, `ahead`, or 200 with the stored result. The 409 for a second
  person goes.
- `POST /findings/ai-triage`: up to 100 findings, all or none, one answer per
  finding. It takes the place of the deprecated bulk route, which keeps
  answering until its end date.
- `GET /findings/{id}/ai-triage`: also `ahead` (left out when it is 0),
  `about_seconds`, `wait_reason`.
- `DELETE /findings/{id}/ai-triage/request`: takes the caller's own request back.
  `DELETE /findings/ai-triage/requests`: all of the caller's.
- `DELETE /findings/{id}/ai-triage/waiting`: ends a waiting run for everybody
  (administrators).
- `GET` and `PUT /organization/settings/ai/queue`: figures and pause. The same for
  the platform's connection in the console (with the screens).
- Errors: `AI_QUEUE_FULL_PERSON`, `AI_QUEUE_FULL_ORG` (429, with waiting and
  limit), `AI_RUN_STARTED` (409, on a cancel).
- Settings: places per connection (there already). The limits 100 and 1,000 are
  not settings.
- Screens are in the pull request after this one: place in line and time,
  Cancel, the reason when it stands still, the bell, "Triage selected".

## Out of scope

- Answers streamed into the triage tab.
- Buying priority, or a priority a person can set.
- Rows for the assistant and explanations: a person looks at the screen, so they
  have the first claim on a place (R4), or are told that the AI is busy.
- Scheduled AI agents keep their own planner. They use the same places, in the
  automatic lane's share.

## Open questions

| Question | Answer |
|---|---|
| R9: should a stored result older than some age run again by itself? | No. The date is shown and "Run again" is next to it. |
| R12: go on under the stricter rule, or end the run and ask again? | Go on. Nobody has to press again, and nothing goes out that was not allowed. |
| R13: may a person cancel their selection of 100 in one step? | Yes, "Cancel all of mine". |
| R17: may the number count runs of other organizations, rounded? (first version) | No, changed on 23 December. "7 before you" tells a person with one request that others have 7, and who asks again and again sees it change. The number counts the own organization; of the others only the time in steps is left, which a person who waits notices anyway. |

## Tests

Worker and requests: `internal/app/aitriage`. Store, on a real database:
`tests/integration/ai_work_queue_test.go`. Order: `pkg/domain/aitriage`.

| Requirement | Test |
|---|---|
| R1, R2, R3 | `TestAIQueue_*` (claim, dead worker, taken up), `TestQueueWorker_TaskFromBefore` |
| R4, R5, R6 | `TestQueue*` in `pkg/domain/aitriage`, `TestQueueWorker_ThirtyPeople` |
| R22 | `TestQueueWorker_ConnectionsTakeTurns`, `TestQueueWorker_NoTurnIsLost`, `TestQueueWorker_TheConnectionServedLastIsGone`, `TestQueueWorker_ARoundEnds`, `TestQueueWorker_AWorkerFreedInARoundKeepsTheTurn`, `TestQueueWorker_ConnectionsTakeTurnsOnTwoServers` |
| R7 | `TestAIQueue_Marks`, `TestQueueWorker_MarkedFindings`, `TestRequest_Full` |
| R8, R13 | `TestAIQueue_WithdrawAllAndCancel`, `TestRequest_PlaceAndCancel` |
| R9 | `TestRequest_NothingChanged`, `TestRequest_OnlyTheFindingsOwnResult` |
| R10, R11 | `TestQueueWorker_RightsRightBeforeTheCall`, `TestQueueWorker_RightsNotReadable` |
| R14, R15 | `TestAIQueue_Pause`, `TestAIQueue_AControlStaysInItsOrganization`, `TestAIQueue_ChangedWhileAClaimWaits`, `TestRequest_Paused`, `TestQueueWorker_ARefusedCallLetsOthersGoFirst`, `TestQueueWorker_FindingsTheProviderFailsOnEnd`, `TestQueueWorker_AnsweredSoonAfterAnOutage` |
| R16 | the store tests in `internal/infra/llm/placestest` |
| R17, R18, R21 | `TestAIQueue_State`, `TestRequest_PlaceAndCancel`, `TestRequest_OthersOnTheConnection`, `TestAIQueueRoutes_OthersOnTheConnection_DB` |
| R19 | `TestCollectorReportsTheSnapshot` |
| R20 | `TestQueueWorker_RightsWhenTheResultIsUsed` |
| R23 | `TestQueueWorker_BackInLineIsTold`, `TestQueueWorker_DeadRunBackIsTold`, `TestQueueWorker_EventsCarryNothing`; web `finding-ai-job.test.tsx`, `ai-triage-button.test.tsx` |
| R7 for assets out of scope | `TestAIQueue_MarksOfHiddenFindingsWait` |
| R7 after a merge of findings | `TestFindingMerge_AITriageMarkFollowsSurvivor` |
| What a claim, a place in line and the look for work read | `TestAIWorkQueue_NeverReadsTheWholeQueue`, `TestAIWorkQueue_WhatOthersHaveWaiting` |
