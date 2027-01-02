# A confirmed change is carried out on the press

- Status: Agreed 2026-12-27
- Related: [ai-acts](ai-acts.md), [agent-tools](agent-tools.md), [RFC-062](../rfcs/RFC-062-mcp-authorization.md)

## Why

A change runs at once unless the organization or the person wants to be asked, or it always asks ([ai-acts](ai-acts.md)). An
application whose change has to be confirmed gets a link. The person opens it, presses Confirm, goes back, tells the application, and the
application calls the same tool again. When it forgets, or the five minutes are over, nothing happens and the person believes it did.
The page also says that a change is no longer as shown, but cannot show how it is now.

## Requirements

- **R1.** Confirm carries the change out and the page says what became of it. The application does not call again.
- **R2.** What runs is stored when the change is proposed: the tool and its exact arguments. Nothing the browser or the application sends
  afterwards changes it.
- **R3.** The act runs with the rights of the connection that asked, read again at the press: the person's permissions, narrowed by the
  scopes and by the organization's rules for AI. It is recorded as made through that application. When the connection has ended, its
  access was narrowed, or the organization switched the kind of work off, nothing runs and the page says so.
  The permissions come from the database, not from the cache. When they cannot be read, nothing is done and the change still waits.
  A call that changes something at once, and one that asks for a press, reads them the same way. When they cannot be read, the answer
  is `unavailable` and nothing is changed or asked.
- **R4.** Just before it runs, the server works the change out again for exactly the records that were shown, whichever tool it is. When the answer differs,
  nothing runs: the page shows the change as it is now, marks what differs, and one more press carries out exactly that. No record
  joins. The 15 minutes do not start again.
- **R5.** The press names the version of the change that the person saw. An older version is refused, also from a second open page.
- **R6.** Two presses at the same moment run it once. The act goes on when the browser is closed.
- **R7.** Each record has its own result: done, asked (another person decides), left out or failed, with a reason code. When every record
  was left out, the change says that nothing changed, with the reasons, and never that it is done. The result and the
  values before the change are kept for 30 days. An answer that cannot be kept, because it is too large or not valid, never hides that
  the change was made: its outcome and counts are kept without it.
- **R8.** A tool can require the sign-in of the organization's rule for critical acts (deleting for good) or for sensitive ones. A critical
  act passes both rules, so the stricter decides. A sign-in counts for the time that the rule gives it, by default ten minutes for
  critical acts: a second press within that time does not ask again. Where the rule is off, none is asked. The card says beforehand that
  a sign-in may be needed. Such a tool never runs at once: it always waits for the person. A press that finds the change different does
  not use up the sign-in.
- **R9.** The application reads the outcome with `get_status`, or by calling the tool again with `confirmation_id`: `waiting`
  with the seconds to wait, the stored result, `refused`, `expired` or `different_arguments`. Only the connection that asked gets one of
  these. For any other, and for an unknown id, the answer is `not_confirmed`. Every answer starts with `state` and `say`: a change made only in
  part is `partly_done`, never `done`, and a change that was cut off is `unknown`, for the person too.
- **R10.** "See all" shows every record of a waiting change with its own values, for every kind of record.
- **R11.** A change that runs at once with a list of records is stored in the same way.
- **R12.** A proposal belongs to one connection.
- **R13.** At most 10 changes of an application wait for one person at a time, over all its connections in the organization, and at most 20
  in an hour may be left unanswered or refused. One more is refused, with links to the waiting ones. Asking again for a change that waits
  gives the same request. See R12a and R12b in [ai-acts.md](ai-acts.md). A change that runs at once waits for nobody and is not counted here.
- **R14.** Once a change is answered, the page gets its result and no longer what it was about. Erasing an account removes all its changes,
  waiting and answered.

## Acceptance scenarios

1. **Done on the press** (R1, R3). A comment waits. The person presses Confirm: the comment is there, marked with the application's name,
   and `get_status` answers `used` with the result.
2. **Changed meanwhile** (R4, R5). Four findings are to be assigned. One was closed since. Confirm changes nothing and the page now says three,
   with the difference marked. The next press assigns three. A second page, still showing four, cannot confirm.
3. **Twice** (R6). Two presses arrive together: one runs, the other is told that the request was answered.
4. **Connection ended** (R3). The person removed the application. Confirm changes nothing and says that the connection has ended.
5. **Fewer rights** (R3). The person lost the permission after the application asked. Confirm changes nothing.
6. **New sign-in** (R8). The person signed in an hour ago and deletes: the page asks for the password or a code first. They delete something
   else three minutes later: it does not ask again.
7. **Somebody else** (R5, R9). Another member, or the same person in another organization, opens the link: not found.
8. **Lost answer** (R9). The application calls again with the id: it gets the stored result, and nothing runs again.

## Permissions and isolation

- Who may press: the person the proposal belongs to, in a browser session, in that organization. API keys and applications cannot reach
  the route. For anyone else the proposal does not exist.
- Data scope: that of the tool, read at the press, for the person, never wider than the connection.
- What could be abused, and what stops it. An application that rewrites its request after the person read it: arguments are stored and the
  press names the version. A page in another site that presses: same-origin and CSRF checks, as for every write. Rights kept by a
  stale page: read again at the press, together with whether the connection still stands: a new password ends it. A flood of proposals: at
  most 10 wait, and what the person presses is their own act, so the limits of changes for an application do not count it.
- Audit: the confirmation, the call of the tool with its result, and a stopped press with its reason.

## Data

- Migration: four columns on `mcp_action_confirmations`.
- Existing data: a request made before the upgrade cannot be carried out and says so; it lives 15 minutes at most.
- Kept: unanswered and refused ones for a day, carried out ones for 30 days. The arguments are removed after a day.
- Size: at most 200 records and 1 MiB for their values.

## Interface

- `POST /api/v1/mcp-access/confirmations/{id}/approve` takes `{"digest"}` and answers the confirmation with `result`. `409` codes:
  `CONFIRMATION_CHANGED` (with the change as it is now), `CONFIRMATION_ENDED`, `CONFIRMATION_RESTRICTED`. `403 STEP_UP_REQUIRED`.
- `GET /api/v1/mcp-access/confirmations/{id}/records` answers every record of a waiting change.
- `GET /api/v1/mcp-access/confirmations/{id}` has `own_setting_asks: true` when the person's own "Ask before each change" is
  the only reason for asking; the page then links to that switch ([AI acts](ai-acts.md), R8m).
- A tool has `plan` (work the change out) and `carry` (make it for exactly the planned records).

## Out of scope

- Correcting a value on the card.
- Taking a change back.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | handler `TestPress_CarriesOutWhatWasAsked`; web `confirm-view.test.tsx` |
| R3 | handler `TestPress_WithTheRightsOfNow`, `TestPress_WaitsWhileTheRightsCannotBeRead`, `TestCall_ChangesOnlyWithTheRightsOfNow`; server `TestMCP_APressAfterTheRightsShrankChangesNothing`, `TestMCP_AChangeAtOnceReadsTheRightsOfNow`; mcpoauth `TestPrincipalOfConnection_DB`, `TestPrincipalOfConnection_ReadsPastTheCache_DB`, `TestWideRead_IsGrantedOnlyWhenChosen` |
| R4, R5 | handler `TestPress_ChangedMeanwhile`, `TestPress_ToolWithoutACard`, `TestEveryChangeIsComparedAtThePress`; mcpoauth `TestConfirmation_AnOlderVersionIsRefused_DB` |
| R6 | mcpoauth `TestConfirmation_TwoPressesRunOnce_DB`; handler `TestPress_GoesOnWithoutTheBrowser`, `TestPress_BrowserClosesDuringTheClaim`, `TestPress_IsBounded` |
| R7, R11 | handler `TestPress_ResultForEachRecord`, `TestAtOnce_IsStored`; mcpoauth `TestConfirmation_ResultIsStoredOnce_DB` |
| R8 | handler `TestPress_NewSignIn`, `TestAToolWithASignInAlwaysAsks`; middleware `TestSignedInAgain_TheStricterRuleDecides` |
| R9 | handler `TestAskingAgainWithAnID` |
| R10 | server `TestMCP_ConfirmationRecords`; web `change-card.test.tsx` |
| R12 | mcpoauth `TestConfirmation_IsForItsPersonAndConnection_DB` |
| R13 | mcpoauth `TestConfirmations_WaitingLimit`, `TestConfirmations_HourLimit`, `TestConfirmations_LimitHoldsWhenCallsCross`, `TestConfirmations_AskingAgainIsTheSameRequest`, `TestConfirmations_ARequestAboutToEndIsReplaced` |
| R14 | handler `TestToMCPConfirmation_KeepsTheAnswerOut`; postgres `TestAccountErasureRemovesConfirmations_DB` |
