# Job dispatch reliability

- Status: Agreed
- Design: none (architecture: [job-dispatch](../architecture/job-dispatch.md), [scan lifecycle](../architecture/scan-lifecycle.md))

## Problem

Scans have to start once, on time, and reach a sensor even when the queue is deep, the platform is under strain
or a client sends the same request again. Six gaps remain:

- An outage of the job signer counts against the jobs themselves.
- Shared sensors only learn about new work on their slow safety poll.
- Two coverage callers can end up running each other's batch.
- Retrying "Run now" starts a second run.
- A sensor's poll gets slower as the queue gets deeper.
- Every API replica races to start the same scheduled scans.

The work is done when each requirement below has a passing test, and the measured costs stay within the figures
given here.

## Requirements

Signer outage (PR 1)
- **R1.** While the job signer does not answer, a sensor's poll claims nothing and answers with an empty list and a
  `Retry-After`. The next try backs off from 5 s, doubling to a maximum of 1 min. When the hold is over, one claim
  asks the signer (the probe) and the others keep waiting (1 s) until it has an answer, so sensors polling at the
  same moment do not all reach a signer that may still be down. A claim admitted as the probe that ends without
  asking the signer (it found no job, or a read failed) ends the probe too, so the next claim probes at once. A signing call
  that began before the signer last failed does not end the hold, whatever its answer.
- **R2.** A job taken back for a reason on the platform's side does not count as a re-queue and is not backed off.
  Those reasons are: the signer is down, or the claimed job could not be read back, stamped or delivered. A
  take-back caused by the job itself still counts. This free take-back is bounded per job: after 5 in a row
  without a successful hand-out of that job, the job is failed with a reason a person can see on its run, and
  other jobs go on. For a cause specific to that job (its own content) that is all. For a cause that does not
  name the job (the database or an organization's policy cannot be read), the count restarts whenever no other
  job was handed out since it began, so a real outage fails nothing however long it lasts, and a job is not
  failed after one or two failures because of an outage that is over. A take-back because the signer is down never counts. The count is kept by each
  API process, so a job that fails on every replica fails after at most 5 tries on each.
- **R3.** Only the signer not answering starts the hold, and only the call to the signer can say so. The signer
  client reports "not answering" (`command.ErrSignerDown`) for no connection, a timeout, a 5xx, a status or body
  no statement can cause, and an unusable envelope. The hold is a positive test of that one error: any other
  error, including one added later, does not start it.
  - A job that cannot be prepared before the signer is asked (its web scope, custom templates, the limits of its
    targets, its instance zone, its pinned content) is that job's own problem. It is left out of the claim, the
    rest of the claim is signed, and other organizations are not held. It is taken back free and fails after 5
    tries with a reason on its run, as in R2. Custom templates that cannot be read, and content the platform
    refuses to pin, fail it at once.
  - A refusal by the signer (400, 403, 413, 429) is an answer: the signer is up, and the job is handled as
    refused. The statuses the signer can answer for one statement are listed under Interface.
  - A caller that hung up during the call is not an outage either.

Shared sensors (PR 2)
- **R4.** The heartbeat of a shared sensor reports how many shared jobs it could take (at most 10), so an idle
  shared sensor picks up new work at its next heartbeat. It runs the same checks as its poll.
- **R5.** Only the count leaves the platform: no organization, job or target is named. An organization's sensor
  never runs the shared count.

Coverage (PR 3)
- **R6.** A coverage run (planning, exploration, page monitoring) scans the targets its own caller built. A second
  caller while a run is active gets "busy", as today.

Repeated start requests (PR 4)
- **R7.** `POST /api/v1/scans/{id}/trigger` and `POST /api/v1/scans/quick` accept an `Idempotency-Key` header.
  - Without the header, nothing changes.
  - A repeat with the same key and the same body within 24 h returns the first answer with
    `Idempotent-Replayed: true`, and starts nothing.
- **R8.** The key is scoped to the organization, the caller (user or API key), the route and, for a trigger, the scan.
  It never replays another caller's answer. A replay checks the caller's current permission and data scope for the
  run it returns. A caller who has lost access gets the refusal, not the stored answer.
- **R9.** The same key with another body returns 422 `IDEMPOTENCY_KEY_REUSED`. A key still in progress returns 409
  `IDEMPOTENCY_KEY_IN_FLIGHT`. If the key store is unavailable, a request that carries the header returns 503 and
  nothing starts. A request without the header is not affected by the key store. A refused or failed start frees
  the key, so a retry runs.

Deep queues (C1, built)
- **R10.** The rows a sensor's poll and heartbeat read do not grow with the number of pending jobs. They grow with
  the number of distinct streams (same placement, run, tool, priority and size).
- **R11.** A runnable job behind any number of jobs that cannot run now is reached within 5 minutes with up to three
  API replicas, measured with 100,000 blocked jobs.
- **R12.** A sensor with free slots is never told to wait longer than the idle interval (30 s) because a check could
  not finish reading the queue.
- **R13.** Every gate still runs on each job offered and again at claim time. Limits on the read only ever leave jobs
  out, never let one in.

Scheduled scans (C4, built)
- **R14.** Each replica claims at most as many due scans as it has free workers (8). It takes them one
  organization after another, oldest due first, and a scan is claimed by one replica at a time.
- **R15.** Each scheduled occurrence starts at most once (unique per scan and time). It is not lost if a replica
  stops between the claim and the run: the claim is a 7-minute lease, and the next due time moves only after the
  outcome is stored.
- **R16.** An occurrence is recorded as missed only when no scheduler ran, or the organization was suspended, while
  it was due. One that waited for a busy scheduler runs late, and the audit log says so. A one-off scan keeps its
  1-hour limit.
- **R17.** A start that fails inside the platform is tried again after 1, 2, 4 and 8 minutes. After 5 attempts the
  occurrence becomes a blocked run `SCHEDULED_START_FAILED`. Other scans are not delayed.
- **R18.** Every scheduled start, including after a takeover, passes all the gates of a manual start.

## Acceptance scenarios

1. **Signer down** (R1, R2)
   - Given pending jobs and a signer that does not answer
   - When sensors poll for an hour
   - Then each poll returns an empty list with `Retry-After`, and no job's re-queue count or back-off changes.
     When the signer answers again, the jobs are handed out signed.
2. **Signer refuses** (R3): a refusal of one job fails that job and does not hold other claims.
2a. **A job that cannot be prepared** (R3)
   - Given a job that cannot be prepared (web scope, templates, limits, zone or pinned content), good jobs of the
     same and of other organizations, and the signer is up
   - When the sensors poll, in the same claim and in the next ones
   - Then the good jobs are handed out every time, the breaker stays closed, and the job that cannot be prepared
     is left out and fails after 5 tries with a reason on its run.
2b. **Sensors poll the moment a hold ends** (R1)
   - Given the signer failed and the hold is over, and 50 sensors poll at once
   - Then one of them asks the signer and the others wait 1 s; when the probe is answered the others go on.
3. **Take-back for another organization** (R2): taking back an id that belongs to another organization changes
   nothing.
4. **A job that can never be handed out** (R2)
   - Given a job whose read-back or stamping keeps failing while other jobs are handed out
   - When sensors keep polling
   - Then that job is taken back without charge at most 5 times in a row, and is then failed with a reason shown
     on its run. The other jobs are handed out as usual.
   - Failures while no job at all is handed out (an outage) do not count, and an outage that is over does not leave
     the job closer to failing.
5. **Shared work at heartbeat** (R4, R5)
   - Given an idle shared sensor and one new shared job it can run
   - When it sends its heartbeat
   - Then `pending_jobs` is 1, and its next poll claims that job. An organization's sensor in the same state gets
     0 from the shared count.
6. **Two coverage callers** (R6): caller A starts a run. Caller B then writes other targets to the same managed
   scan. A's run still scans A's targets, and B gets "busy".
7. **Retry of Run now** (R7)
   - Given a request with key K that started run X
   - When the same caller sends it again with K
   - Then the answer is run X with `Idempotent-Replayed: true`, and there is still one run.
8. **Key refusals** (R8, R9)
   - Another member, or another organization, sending K starts its own run.
   - K with another body gets 422, and K while the first request is running gets 409.
   - A key store that is down gives 503 and no run.
   - A start refused by a gate frees K.
   - A caller who sent K and has since lost `scans:execute`, or the run's assets from their data scope, gets the
     refusal on a repeat, not the stored answer.
   - Without the header, a key store that is down changes nothing.
9. **Job behind blocked ones** (R10, R11, R13)
   - Given 100,000 jobs that cannot run (busy host, refusal, missing tool), with more of higher rank arriving
   - When one runnable job is added
   - Then a sensor claims it within the bound.
   - Jobs of another organization, pinned to another sensor, in another zone or for a missing tool are never
     offered.
10. **Slow check, free slots** (R12): a check that stops early with free slots advises 30 s. With no free slot, or
   when it ran out of time, the advice is as before.
11. **Two schedulers** (R14, R15): two replicas on one database start 90 occurrences across 3 organizations
    exactly once each, each in its own organization.
12. **Replica stops** (R15): a replica that stops at any of nine points between the claim and the outcome loses
    nothing and doubles nothing.
13. **Backlog and outage** (R16): a backlog of 60 on 4 workers drains with no miss. An outage or a suspension is
    still recorded as missed.
14. **Always failing** (R17): five tries, then a blocked run. Other scans run on time.
15. **Gate refusal** (R18): a scheduled start that a gate refuses becomes a blocked run with its reason.

## Permissions and isolation

- **Who may do it:** no route, permission or gate changes. The trigger and quick-scan routes keep their
  permission (`scans:execute`), checked before the key is looked at.
- **Data scope:** unchanged. Scheduled starts and retries go through the same trigger gates, scope and exclusions.
- **Another organization:**
  - Every organization read filters on the organization.
  - Take-backs and settling writes check organization, sensor and status.
  - The scheduler's claim returns ids only, and every later write filters on the scan's own organization.
  - An idempotency key never crosses organizations or callers.
  - Negative tests are in the tests table below.
- **What could be abused, and what stops it:**
  - An organization with many or failing scans delaying others: claims rotate per organization, workers are
    bounded, and failed starts back off.
  - Claims are held only when the platform's own signer call does not answer.
  - A client replaying keys to see other answers: the key is scoped to the caller and the organization.
  - A shared sensor learning about organizations: it receives a count only.
- **Audit:** a late scheduled start, a missed occurrence and a blocked run are recorded as today, and an idempotent
  replay starts nothing new. No new audit events are added.

## Data

- **Migrations (C1, C4):** all additive, with no change to existing data, and safe while the API keeps running.
  - Two partial indexes on `commands`, built concurrently: 0.9 s and 0.3 s on 500,000 commands.
  - Three nullable or constant-default columns on `scans`.
  - `tenants.active_since`, nullable.
  - One index on `scans`, built concurrently: 0.1 s on 100,000 scans.
  - PRs 1 to 4 have no migration.
- **Existing data:** unchanged.
- **Size:** at 100,000 pending jobs:
  - The organization claim takes 64 ms, down from 11.4 s. With every host busy it takes 1.4 s, down from 11.7 s.
  - The doorbell takes 36 ms.
  - The shared count is one shared poll limited to 10: 79 to 140 ms per heartbeat at 50,000 shared jobs.
  - The scheduler claim takes 4 to 8 ms at 100,000 due scans. The old query read them all in 106 to 132 ms.
  - Inserting jobs is about 6 to 13% slower because of the two new indexes.

## Interface

- **Sensor poll:** while the signer is down, it answers 200 with an empty list and `Retry-After`.
- **What the signer answers for one statement.** The signer's sign handler (`internal/signer/service.go`,
  `handleSign` and `Sign`) answers a well-formed request with these statuses; the client
  (`internal/infra/signer/client.go`, `SignJob`) treats each as follows:

  | Status | Where the signer sends it | Depends on the job | The client reports |
  |---|---|---|---|
  | 200 | `handleSign` after the signing log is written | no | a signature (an envelope that does not parse is "not answering") |
  | 400 | `validate` (`policy.go`), shape rules (`shared.go`, `lookup.go`, `feedrelay.go`), an unreadable body | yes: targets, templates, zone, shape | refused |
  | 403 | ledger and zone checks (`ledger.go`, `zones.go`), shared, lookup and feed relay rules | yes: a job outside the ledger | refused, and for good |
  | 413 | `validate` (`policy.go`), statement over its size; `Sign`, a statement that is over the size limit once written | yes: a very large target list | refused |
  | 429 | `Sign`, the per-organization or per-sensor ceiling | yes: the volume of an organization or sensor | refused (the signer is up) |
  | 405, 415 | `handleSign`, a request that is not a POST of JSON | no: the client always sends one | not answering (a signer that does not match the API) |
  | 500 | `Sign`: sequence store, randomness, encoding or the signing log failing | no: the sequence store, randomness and the log are the signer's own; the statement is written from typed fields (strings, integers, times in a 1 h window of the signer's clock, no floats or free-form values), so its encoding cannot fail, and its size is checked before signing (413 above) | not answering |
  | 401, 404, 408, 502, 503, 504 and any other | not sent by the signer; a proxy or a wrong service in the way | no | not answering |

  A 4xx whose body is not the signer's refusal (`{"error":"refused",...}`) is not an answer about the statement,
  so it is "not answering".
- **Heartbeat:** `pending_jobs` is now set for shared sensors.
- **Trigger and quick scan:**
  - New request header `Idempotency-Key`.
  - New response header `Idempotent-Replayed`.
  - Errors 409, 422 and 503 with the codes in R9.
  - The console does not send the key: its buttons are already disabled while a request runs.
- **Scan runs:** new blocked run code `SCHEDULED_START_FAILED`.
  - en: "Could not start: internal error"
- **Settings:** none. All behaviour is on, with no new switch, and nothing new blocks people.

## Out of scope

- Merging repeated blocked runs that automation creates.
- Idempotency keys sent by the console.
- A wake-up over the control stream for shared sensors (they do not use the stream).
- Caching the shared poll's plan.

## Open questions

| Question | Answer |
|---|---|
| Should the console send idempotency keys? | No, for now. A double click is already prevented, and a per-click key would not catch it anyway. |
| Can a replica die halfway through creating a run's jobs? | Yes, as before: the run ends at its deadline and is not started again. Listed under known limits in job-dispatch. |

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `command` `TestSignerBreaker_HoldsClaimsAndChargesNothing` |
| R2 (other organization) | `postgres` `TestRequeue_PlatformUnclaimChargesNothing` |
| R2 (bound) | `command` `TestSignerBreaker_FreeTakeBackIsBounded` |
| R2 (not specific to one job) | `command` `TestSignerBreaker_PlatformWideErrorNeverCountsTowardsTheBound`, `TestSignerBreaker_OneJobThatKeepsFailingFailsWhileOthersAreHandedOut`, `TestSignerBreaker_OutageThenRecoveryDoesNotFailAJobEarly` |
| R1 (probe) | `command` `TestSignerBreaker_OneClaimProbesAfterTheHold` |
| R1 (probe never reaches the signer) | `command` `TestSignerBreaker_AProbeThatNeverReachesTheSignerFreesTheNextClaim` |
| R1 (stale success) | `command` `TestSignerBreaker_ASuccessThatBeganBeforeTheOutageDoesNotCloseIt` |
| R3 | `command` `TestSignerBreaker_RefusalDoesNotHold`, `TestSignerBreaker_RefusalsNeverHold`, `TestSignerBreaker_OnlyATypedOutageOpensIt` |
| R3 (a job that cannot be prepared) | `command` `TestSignerBreaker_AJobThatCannotBePreparedDoesNotStopTheOthers` |
| R3 (size) | `signer` `TestSign_StatementOverTheLimitIsRefused` |
| R3 (claim by id) | `command` `TestSignerBreaker_TransitionHoldsClaimsOnlyForATypedOutage` |
| R3 (client) | `signer` `TestSignJob_OnlyAnAnswerNoStatementCanCauseIsAnOutage`, `TestSignJob_NoAnswerIsAnOutageButAHangUpIsNot` |
| R4 | `sensor` `TestDoorbell_SharedSensorHearsSharedWork` |
| R4, R5 | `postgres` `TestSharedClaim_DoorbellCountsWhatThePollOffers` |
| R6 | `scan` `TestTriggerCoverage_RunsTheCallersScanAsBuilt` |
| R7, R8, R9 | `handler` `TestIdempotentStart` (no key, replay, reuse, other member, other organization, refusal frees key, in flight, bad key, no store, store down; to be added in PR 4: lost permission, lost data scope, no header with store down) |
| R10 | `postgres` `TestBoundedClaim_WorkDoesNotGrowWithTheQueue`, `TestFairPoll_BoundedReadKeepsOrder` |
| R11 | `postgres` `TestBoundedClaim_ReachesCommandBehindUnclaimableOnes`, `TestBoundedClaim_ReachedWhileHigherRankedOnesArrive`, `TestBoundedClaim_AlternatingHeadDoesNotResetTheSweep`, `TestSharedClaim_ReachesJobBehindUnclaimableOnes` |
| R12 | `sensor` `TestDoorbell_NothingFoundInterval`; `postgres` `TestDoorbell_SlowCheckStillGetsJobBehindBlockedOnes` |
| R13 | `postgres` `TestBoundedClaim_PositionsAreTenantScoped`, `TestBoundedClaim_NothingClaimableStaysUnclaimed`, `TestFairPoll_MaterializedCountsAreTenantScoped` |
| R14, R15 | `postgres` `TestClaimDueScans_OneWinnerPerOccurrence`, `TestScheduleClaim_SettleIsTenantScopedAndCompareAndSet`; integration `TestTwoReplicas_SchedulerClaimsEachOccurrenceOnce` |
| R15, R16, R17 | `scan` `TestScanScheduler_DB` (stop points, backlog, outage, suspension, failing scan) |
| R16 | `scan` `TestScheduler_MisfireIsRecordedAndAnnouncedOnce` |
| R18 | unit `TestScanScheduler_StartsThroughTheTriggerGates` |
