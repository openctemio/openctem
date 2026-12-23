# A Jira connection test that proves the login

- Status: Agreed
- Design: none. How it works: [ticketing integration](../architecture/ticketing-integration.md)

## Problem

The connection test read a page that Jira Cloud answers to anybody, so a wrong token could
look connected. A new token kept the good result of the old one, and a test without an
answer stopped the connection until a person came back. Solved when "Connected" means that
Jira accepted this login, and an outage heals by itself.

## Requirements

- **R1.** The test asks Jira who the account is. A refusal, or an answer that is not an
  account, is a refused login.
- **R2.** With a default project it also checks the rights tickets need there. A missing one
  is named and keeps the connection connected. Rights Jira did not answer about are said to
  be not checked.
- **R3.** A new address, account or token ends the proof of the old one: the connection is
  not tested, its last sync time is empty, and it is tested at once.
- **R4.** No answer (no connection, 5xx, 429) is no refusal. The connection is tested again
  by itself after 1, 2, 4 ... minutes, at most an hour apart, until Jira answers. A login
  that was not proven stays "not tested" and says that Jira did not answer.
- **R5.** A refused login stops and is not tried again.
- **R6.** Nothing is lost meanwhile: a finding due for an automatic ticket is held and gets
  it when the connection works; a status move waits. When another connection works, a ticket
  that names no connection goes there, as before.
- **R7.** A result never overwrites an address, an account or a token saved while the test
  ran, and one replica tests a connection at a time: a result is stored only while its test
  still holds the claim. A suspended organization's connections wait.

## Out of scope

- Testing a working connection on a schedule.
- Comments about a retest or a scan: they are posted once and not repeated after a failure, as before.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/infra/jira` `TestTestConnection_ProvesTheLogin`, `TestTestConnection_AnswerThatIsNotAnAccountIsNotALogin` |
| R2 | `internal/infra/jira` `TestCheckProjectRights`, `TestTestTicketingConnection_ChecksLoginThenProjectRights`; `internal/app/integration` `TestTestIntegration_TicketingRightsNotChecked` |
| R3 | `internal/app/integration` `TestUpdateIntegration_NewLoginEndsTheOldProof` |
| R4, R5 | `internal/app/integration` `TestTicketingRetry_NoAnswerIsTriedUntilJiraAnswers`, `TestTicketingRetry_OutageDuringATest`, `TestTicketingRetry_RefusedStaysStopped`; `web` `connection-note.test.ts` |
| R6 | `internal/app/jira` `TestAutoCreate_WaitsForTheConnection`, `TestSyncFindingStatus_WaitsForTheConnection`; `internal/infra/jira` `TestResolve_WaitingConnection`; `internal/infra/controller` `TestDurableJobsController_WaitingIsNeverGivenUp` |
| R7 | `internal/infra/postgres` `TestConnectionRetries_DB`; `internal/app/integration` `TestTicketingRetry_OneReplica` |
