# A signer rate refusal waits instead of charging the job

- Status: Agreed
- Design: none (builds on [job dispatch reliability](job-dispatch-reliability.md), R2 and R3)

## Problem

The job signer limits how many statements it signs per organization (50 per second, burst 500) and per sensor
(20 per second, burst 200). Past the limit it answers 429. Today the platform handles that answer like a refusal of
the job: the job goes back to the queue as a counted return (`requeue_count` plus a back-off of up to 5 minutes).
A job fails with "max re-queues exceeded" after 50 returns.

A rate ceiling is not about the job, and it is not an outage. In a long busy period (a large queue of one
organization, many sensors polling together) a job at the back can be refused again at every claim. The delays grow
to 5 minutes, so 50 returns take hours, but they can add up, and the job then fails for a reason that has nothing to
do with it. The work is done when a rate refusal never uses up a job's returns, never opens the signer breaker, and
still cannot make a claim loop without limit.

## Requirements

- **R1.** A 429 from the signer takes the job back without a counted return and without a back-off
  (`UnclaimForPlatform`, as for a signer outage).
- **R2.** A 429 does not open the signer breaker and pauses only the organization or sensor that was refused.
- **R3.** The rest of a claim after a 429 for one organization is not asked of the signer again in that claim
  (the ceiling is reached; asking again only spends the ceiling). Other organizations in the same shared claim
  are still signed.
- **R4.** The organization whose ceiling was reached is told to come back after a short pause: its next claims
  return an empty list with `Retry-After` of 1 s (the time its bucket needs to refill 50 statements), kept per
  process and per organization, and dropped on the first signed job of that organization.
- **R5.** The bound on free take-backs never applies to a rate refusal. It cannot fail a job. The job ends by its own
  expiry, its run's deadline or a cancel, as any waiting job does.
- **R6.** The 429 reason (`tenant_rate_limited` or `sensor_rate_limited`) is kept in a metric label, so an operator sees which
  ceiling was reached.
- **R7.** The console says why the job waits: the job carries the withheld code `signer_rate_limited` ("the job
  signer's rate limit was reached; the job waits and goes out in a moment"), shown on the run's task like any other
  placement code, with its fix text, in English and Vietnamese.

## Acceptance scenarios

1. **Busy organization** (R1, R5)
   - Given an organization with 2,000 pending jobs and a signer ceiling of 500 burst, 50 per second
   - When sensors poll for an hour
   - Then every job is signed in the end, and none has a counted return or fails with "max re-queues exceeded".
2. **Other organizations unaffected** (R2, R3)
   - Given organization A reached its ceiling
   - When organization B's sensor polls, in the same shared claim or the next
   - Then B's jobs are handed out and the breaker is closed.
3. **One sensor's ceiling** (R1, R4): a sensor that reached its own ceiling is told to wait; another sensor of the
   same organization is served.
4. **A refusal that is about the job** (R1): 400, 403 and 413 keep their handling (counted return, or failed for
   good).

## Permissions and isolation

- **Who may do it:** no route or permission changes.
- **Data scope:** unchanged.
- **Another organization:** the pause is keyed by organization and applies only to it.
- **What could be abused, and what stops it:**
  - An organization using the signer's ceiling to starve others: the ceiling is per organization and per sensor
    already, and the pause is per organization.
  - A claim that loops on a refused job: R3 stops asking in the same claim, R4 paces the next ones.
  - A job that waits for ever: it still ends by its expiry and its run's deadline.
- **Audit:** no new events.

## Data

- **Migration:** none. The pause is in the API process.
- **Existing data:** unchanged.
- **Size:** one map entry per organization that reached a ceiling, dropped on its first signed job or after 1 min.

## Interface

- **Sensor poll:** an organization whose ceiling was reached gets `200`, an empty list and `Retry-After: 1`.
- **Metrics:** the signer refusal counter keeps the `tenant_rate` and `sensor_rate` reasons.
- **Settings:** none.

## Out of scope

- Changing the signer's ceilings.
- Spreading the signing of one large run over time on the platform side.

## Open questions

| Question | Answer |
|---|---|
| Should rate refusals count towards the bound on free take-backs, so a job cannot wait for ever? | No (R5, decided): the bound would fail the job after 5 refusals, which is the harm this spec removes. The job's expiry and run deadline end it. |
| Is 1 s the right pause? | 1 s: the bucket refills 50 statements per second, a claim takes about 10 jobs. |

## Tests

| Requirement | Test |
|---|---|
| R1, R5 | `command` a 429 takes the job back free and never fails it |
| R2, R3 | `command` a 429 pauses only the refused organization and does not open the breaker |
| R4 | `command` the paused organization gets an empty claim, then is served after the pause |
| R6 | `command` the refusal metric carries the reason (existing `SignerRefusalsTotal` label) |
| R7 | `command` the job's withheld code is `signer_rate_limited`; `command` every withheld code has its English text; `web` every placement code has its wording |
