# A broken audit log is told to the administrators

- Status: Agreed
- Design: [audit hash chain](../architecture/audit-hash-chain.md)

## Problem

Every hour the server checks that no audit log entry was changed or removed. A break goes to the server log and a metric
only, and the administrators' own log is checked only when somebody asks. Solved when a break in any of these logs
reaches the platform administrators once, within about an hour.

## Requirements

- **R1.** A new break in the log of an organization, the sign-in log or the administrators' log is told to the active
  platform administrators by e-mail and the alert webhook, as critical.
- **R2.** The hourly check walks the administrators' log too, first.
- **R3.** A break is told once, also across restarts and replicas. A further break is told again. A repaired one is
  forgotten.
- **R4.** When no channel accepted the message, the next run sends it.
- **R5.** A chain that cannot be checked in one run keeps its known breaks. A run that ends early tells what it found.
- **R6.** The message says which kind of log and how many entries, the possible causes (a change, a restored copy, an old
  version of the platform) and where to look. It names no organization, person or row.
- **R7.** The log line and the metric stay as they are.

## Acceptance scenarios

1. **Changed entry** (R1, R6): given two entries of one organization were changed in the database, when the check runs,
   then one critical message says "the log of one organization" and "2 entries", without a name.
2. **The administrators' log** (R2): given an entry of it was changed, then the message says so.
3. **Restart** (R3): given the message was sent, when the API restarts, then it is not sent again; one more changed entry
   sends a second message.
4. **Mail refused** (R4): then the next run sends it, once.
5. **Check fails once** (R5): given a known break, when the walk times out and works again an hour later, then nothing is
   sent.
6. **5,000 breaks** (R3): then one message is sent and what is remembered fits one setting.

## Permissions and isolation

- Who: nobody new. The platform administrators are told that an organization is affected, not which one; the server log
  has its id.
- What could be abused: many breaks to hide one. Each new break is counted, and a message goes out at most once a run.
- Audit: none, the check changes nothing.

## Data

No migration. The platform setting `audit_chain.told` holds up to 300 short hashes and the number of the rest.

## Interface

Subject: "[CRITICAL] Audit log: entries were changed or are missing". No page and no setting.

## Out of scope

- Telling the owners of the organization.
- A chain that can never be checked, and changes that write no entry at all.
- Above 300 breaks only a growing number is told, not an exchanged one.

## Open questions

None.

## Tests

| Requirement | Test (`internal/infra/controller`) |
|---|---|
| R1, R3, R6 | `TestAuditChainBreakReachesTheAdministrators` |
| R6 | `TestAuditChainMessageSaysWhereToLook` |
| R2, R5 | `TestAuditChainSystemAndAdministratorLogsAreTold` |
| R3 | `TestAuditChainManyBreaks`, `TestAuditChainVerifyIsExclusive` |
| R4 | `TestAuditChainMessageIsTriedAgain` |
| R5 | `TestAuditChainFailedWalkForgetsNothing`, `TestAuditChainPartialRunStillTells` |
| R7 | `TestAuditChainVerify_PersistingBreakAlertsOnce`, `TestAuditChainVerify_NewBreakStillPagesWhenAnotherKnown` |
