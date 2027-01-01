# CI pipelines in busy hours

- Status: Building
- Design: [CI runner identity](../architecture/ci-runner-identity.md)

## Problem

Many pipelines often start at once and share a few egress addresses. Valid
sign-ins and run token calls use up the limits meant for refused attempts,
refusals do not all say when to come back, and every waiting verdict call
asks the database on its own. Solved when 1,000 valid sign-ins from one
address in one minute are all admitted and waiting costs one query loop.

## Requirements

- **R1.** In both sign-in limits (organization with issuer and address, and
  address) only refused attempts stay counted; a sign-in answered 2xx gives
  its place back. The address place is taken before the body is read. Over the
  address limit at most 150 bodies of one address and 200 of a server are read
  at once, each within 3 seconds; otherwise 429.
- **R2.** A sign-in refused by the organization's limit does not stay counted
  in the address limit, so the address limit counts tokens that were checked
  and refused. A refused sign-in whose body took more than a second to arrive
  stays counted in the address limit.
- **R3.** Over a limit, a sign-in is still admitted when the organization
  registered the token's issuer and the token passes that trust
  configuration with keys already held. This check makes no network request.
  At most 8 run at once per server (4 per organization) and a sign-in waits
  at most 2 seconds for a place, and at most 200 wait (150 per organization).
  Any other over-limit sign-in is 429.
- **R4.** Every 429 of the sign-in, CI run, ingest rate and ingest
  concurrency limits, and the 503 at the server's concurrency cap, carries
  `Retry-After` with a random spread, at most 120 seconds (1 to 5 seconds at
  the server's cap).
- **R5.** Refused uploads of one organization are spread: each gets the next
  turn, one turn for each upload the limit allows, plus up to a second at
  random. The ingest rate and concurrency limits share the turns.
- **R6.** The address limit of the run routes gives the place back as soon as
  the run token proves valid, not when the call ends. A token that does not
  prove valid stays counted and is refused before the database when the
  address is over its limit.
- **R7.** Verdict and upload status calls that wait share one query loop per
  server (every 250 ms).
- **R8.** At most one call of a run, 50 of an organization and 200 of a server
  wait at once. A further verdict call with uploads still pending is answered
  at once `503 INGEST_PENDING` with `Retry-After`; a further upload status
  call gets the current status at once. A run with nothing pending gets its
  verdict without waiting.
- **R9.** A failed or panicking query of the shared loop fails no waiting call: it is
  asked again at the next step, and each call ends at its own deadline as
  still pending.
- **R10.** No organization sees another's state through the shared loop.

## Acceptance scenarios

1. **Storm** (R1, R3): 1,000 valid sign-ins from one address in one minute,
   200 at a time, are all admitted.
2. **Wrong tokens** (R1, R2): the 61st refused sign-in of a minute for one
   organization, issuer and address is 429.
3. **Polls** (R6): 300 runs behind one address each ask once: no 429.
4. **Waiting** (R7, R8): 1,000 waiting calls cause at most 5 queries a second;
   the 201st is answered at once.

## Permissions and isolation

- Who may do it: a CI job with a token its organization's trust
  configuration admits, or a run token.
- Data scope: unchanged; a run token reaches its own run only.
- Another organization: its limits, places and uploads are its own; the
  over-limit check and the waiting places have a per-organization share.
- What could be abused, and what stops it: refused attempts stay limited;
  the over-limit check is bounded and offline; waiting is bounded.
- Audit: unchanged.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: at most 200 waiting runs per server in one indexed query.

## Interface

No new setting and no new code. With Redis unavailable each server limits in
its own memory, as before; R1 to R3 apply there too. The waiting limits are
per server and do not use Redis.

## Out of scope

- The CI tool, upload queue picking, disk limits and the worker loop.

## Open questions

| Question | Answer |
|---|---|
| A new server holds no issuer keys yet | Over-limit sign-ins are 429 until one in-limit sign-in has fetched the keys |

## Tests

| Requirement | Test |
|---|---|
| R1 | `middleware.TestCIExchange_ValidTokensFromOneAddressAreNotLimited`, `TestCIExchange_WrongTokensStayLimited`, `TestCIExchange_StormWithRedis`, `TestCIExchange_SlowOverBudgetBodiesAreBounded`, `TestCIExchange_SlowOverBudgetBodyHasADeadline` |
| R2 | `middleware.TestCIExchange_JunkTokensDoNotBlockValidOnes`, `TestCIExchange_OtherOrganizationUnaffected`, `TestCIExchange_SlowRefusedBodyStaysCountedOnTheAddress` |
| R3 | `middleware.TestCIExchange_OverBudgetLaneIsBounded`, `TestCIExchange_UnknownIssuerIsNotChecked`, `cirun.TestCIExchange_OverBudgetNeverFetchesKeys`, `cirun.TestPrecheckSignIn_AdmitsOnlyWhatTheTrustAdmits` |
| R4 | `middleware.TestEveryOverloadAnswerHasRetryAfter`, `handler.TestIngestPendingRetryAfterIsSpread` |
| R5 | `middleware.TestRetryAfter_TurnsAreSpread` |
| R6 | `routes.TestCIRun_PollsOfManyRunsBehindOneAddress` |
| R7 | `cirun.TestGateWait_OneQueryLoopForManyWaiters` |
| R8 | `cirun.TestEvaluate_SecondWaiterOfARunAnswersAtOnce`, `TestEvaluate_WaitersNeverExceedTheirShare`, `TestUploadStatus_OverShareAnswersAtOnce` |
| R9 | `cirun.TestGateWait_FailedQueryIsAskedAgain`, `TestGateWait_PanickingQueryIsAskedAgain` |
| R10 | `cirun.TestGateWait_TenantSeesOnlyItsRun`, `postgres.TestUnfinishedUploadsStayInTheirOrganization` |
