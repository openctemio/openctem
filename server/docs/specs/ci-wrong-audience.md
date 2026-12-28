# CI: a job with the wrong audience is easy to see and to fix

- Status: Building
- Design: [RFC-051](../rfcs/RFC-051-ci-runner-identity-and-gate.md)

## Problem

A CI job proves who it is with a token made for one audience. When the audience
is wrong, every job of that pipeline is refused. The reason stands on
Connections, below the list, and only there: no alert, a green status above it,
and an advice that names the default audience even when the connection has its
own. It is solved when an administrator is told, sees which connection it is,
and copies the right value.

## Words

- **Signed refusal**: the signature of the token was right, and the token was refused for its audience, its times, its lifetime or a missing field.
- **Shared service**: a hosted CI service where anybody can get a signed token.

## Requirements

First change:

- **R1.** Refusals are counted for each CI address and cause. A refusal without a right signature never changes the count or the cause of a signed one.
- **R2.** The count says its period: "120 times since 3 Dec 2026, last 2 minutes ago". After 7 days without a refusal, a new one starts a new period.
- **R3.** An alert is raised when one cause of signed refusals reaches 20 in its period and the last one is less than 30 minutes old. One alert per CI address, not repeated while it lasts. It ends after 24 hours without a refusal, or when no enabled connection uses the address.
- **R4.** Shared services raise no alert. They are on the page as before.
- **R5.** The alert names the connection, the cause and the count, and links to the connection. A token does not say which connection it was meant for: when several enabled connections use the address, the alert names the address and all of them, and links to the list. It never contains an audience.
- **R6.** The status sentence, the row of the connection, its panel and the notice above Pipelines use the signed refusals whose last one is at most 7 days old, and compare it with the last accepted job of that connection:
  - Refused after the last accepted job: a warning with the count and the reason. An accepted job of another connection does not hide it.
  - Accepted after the last refusal: it works, and a quiet second line says how many were refused before that.
- **R7.** For a wrong audience the page shows the badge "Wrong audience" and the audience of the connection with a Copy button. When several connections use the address, each is named with its own.
- **R8.** A space, a tab or a line break at the start or the end of the audience does not refuse a job. In the default audience `openctem:tenant:<id>` this holds around the organization id too, because a space at the start of the pasted id lands after the colon. It holds for the token, for the audience of the connection, and for the check of a sample token. The audience of a connection is saved without it. Nothing else is accepted: white space inside the value, other letters, upper case and text around it refuse the job as before. An audience without a value matches nothing.
- **R9.** The job's log says what is wrong with the audience, on a CI server of the organization's own. When the audience has the default form with another id: "the token was made for another organization id than the one in OPENCTEM_TENANT_ID". No text shows an id. A value that contains one is not quoted: the log says that it is left out. A value never looks empty when it is not.

Second change:

- **R10.** For a signed refusal of a CI server of the organization's own, the page shows the project of the last refused job, and its audience when the audience is the reason. Nothing of any other token is kept: anybody can write those, also on a shared service.
- **R11.** Both are text from outside: control characters removed, at most 255 bytes, shown as text and never as a link. They are in no alert and no log of a job.
- **R12.** When the refusals cannot be loaded, the status sentence and the connection's panel say so, with Retry, and are not green. The Pipelines tab says it too, with the read it already makes.
- **R13.** When a token has a wrong audience and has expired as well, the job's log names both. It counts as a wrong audience.
- **R14.** Saving a connection whose stored audience differs only in white space (R8) changes nothing about the audience: the old audience that its pipelines may still use stays valid.
- **R15.** The job's log arrives whole for every cause. An error text is cut at 300 characters, so each text says what is wrong, then what to do, then the value from the token, shortened.

## Acceptance scenarios

1. **Wrong audience** (R1, R3, R5): Given a connection to a self-managed server, when 20 jobs come with another audience, then one alert names the connection and the cause.
2. **Still going on** (R3): Given that alert, when more jobs are refused, then there is no second alert.
3. **Once a night** (R3): Given that alert, when the next refusal comes 20 hours later, then it is the same alert.
4. **Fixed** (R3): Given that alert, when 24 hours pass without a refusal, then it ends.
5. **Made-up tokens** (R1, R3): Given somebody sends tokens with a wrong signature, then there is no alert, and the count of the wrong audience stays right.
6. **Shared service** (R4): Given a connection to a shared service, when 20 jobs come with another audience, then there is no alert and the page shows them.
7. **Green before** (R6): Given a connection that accepted a job last week, when a job is refused today for its audience, then the sentence and the row say so and link to the reason.
8. **Fixed on the page** (R6): Given jobs were refused yesterday, when a job of that connection is accepted today, then the sentence and the row say it works, and a quiet second line has the count.
9. **One pipeline works, another does not** (R6): Given two pipelines of one connection, when one is accepted and the other is refused after it, then the row shows the accepted job and the refusal as a warning.
10. **Two connections, one address** (R5, R7): Given two connections to one CI address, when jobs are refused there, then one alert names the address and both, and the page shows the audience of each.
11. **The count cannot be stored** (R1): Given the record fails to save, when a job signs in, then it gets the same answer as always.
12. **Own audience** (R7): Given a connection with its own audience, then the page shows and copies that one, not the default.
13. **Pasted white space** (R8): Given the organization id was pasted with a space, a tab or a line break at either end, when the job signs in, then it is accepted and the run is in that organization. The same id with a space inside, and the id of another organization with a space, are refused.
14. **Another organization** (R1, R3): Given two organizations with the same CI server, when the jobs of one are refused, then the other sees nothing and gets no alert.
15. **No right to change CI** (R6, R10): Given a member who may only read CI, or has no right on CI, then the list of refusals answers 403 and the page asks for nothing.
16. **Two connections that differ only in white space** (R8): Given two connections to one address whose audiences were typed with and without a space, then both are saved with the same audience, and the rules of each decide which one a job uses.
17. **Other organization in the log** (R9): Given a job whose audience names another organization, when it is refused, then its log says so without an id. A token nobody signed gets the general text.
18. **Text from outside** (R11): Given an audience with markup, a line break or 5,000 characters, then the page shows short plain text.
19. **Made-up text** (R10): Given a token with a wrong signature, or a token of a shared service, when it is refused, then nothing of its text is kept.
20. **Refusals not loaded** (R12): Given the list of refusals fails to load, when an administrator opens the page, then the sentence, the panel and the Pipelines tab say that refused jobs could not be checked. A member who may only read sees no such line.
21. **Two mistakes** (R13): Given a token with a wrong audience that expired an hour ago, when the job sends it, then the log names both and how to fix them. The same token without a right signature gets the general text.
22. **Edit of an old connection** (R14): Given a connection saved with a space in its audience and an old audience still valid, when its name is changed, then the old audience stays valid. When the audience is changed, it ends.

## Permissions and isolation

- Who may do it: the list of refusals keeps its permission to change CI (`scans:ci:write`). It returns no configured audience: the page takes it from the connection, which keeps its permission to read CI. The time of the last accepted job of a connection comes with the refusals only for a member who may read CI as well (`scans:ci:read`).
- Data scope: connections belong to the whole organization, as today.
- Another organization: every record, count and alert is kept per organization. An address is recorded under its name only when that organization configured it.
- What could be abused, and what stops it: a stranger cannot raise or hide an alert, because only signed refusals count and each cause has its own count. Somebody who holds a token of the organization's own CI server can raise one alert per CI address. Every signed refusal of such a server is written at once, so the count is exact; the limit on sign-ins (60 a minute for each address) bounds the writes. All others are written at most once in 30 seconds.
- White space (R8): the audience stops a token made for one organization, or for another service, from being used at a different one. It does so by the value it names, and that value still has to be equal. White space at the ends names nothing: the organization id is already trimmed where the job sends it, and no two connections can have audiences that differ only in it, because both are saved without it. An audience of one's own has to contain the organization id too, where the CI service lets the job choose it. To gain something, somebody would need a token signed by a CI server the organization connected, whose audience names that organization, which is a token that was made for it. The signature and the issuer are checked before the audience is looked at, and the rules, the use of a token only once and its times are checked as before.
- The job's log (R9): the reason is told only after the signature and the issuer are verified, and never on a shared service, where anybody can hold a signed token. It compares the token with the id the job itself sent, so it says nothing about a connection or whether an organization exists.
- Audit: unchanged. A refused job of this kind writes no audit event.

## Data

- Reads: the notice above Pipelines comes with the list of refused jobs, one read for every load of the page, whether a job was refused or not. The connections are read for it only when one was.
- Migration, first change: the cause becomes part of the key of `ci_unverified_refusals`. The table holds a few rows per organization, so the lock lasts milliseconds.
- During the upgrade a server of the previous version can still write. Its new record fails, because the key it names is gone, and its update of an address that already has several causes fails too. It writes a warning in its log, that count is lost, and the job gets the same answer as before.
- Migration, second change: two text columns with a length limit, empty for existing records. A server of the previous version keeps writing without them.
- Existing data: kept. A count from before the upgrade stays with the cause seen last.
- Size: at most 20 records for unknown addresses, and 17 for each configured address.

## Interface

- Badge "Wrong audience". Text: "The job asked for another audience. Use this one in the pipeline (GitLab: `id_tokens`, `aud`):", then the value and Copy.
- Alert: "CI jobs refused: <connection>". "120 jobs were refused since 3 Dec 2026. Reason: the token has the wrong audience. The CI/CD page shows the right value."
- No new setting. The alert uses the existing event "CI token refusals".

## Out of scope

- Accepting an audience that differs in anything but white space at its ends.
- Telling a job on a shared service more than today.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `TestUnverifiedRefusals_PerCauseAndPeriod_DB`, `TestCIWrongAudience_CausesDoNotMix`, `TestExchange_SignedRefusalsAreCountedExactly`, `TestExchange_FailedCountKeepsTheAnswer` |
| R3, R5 | `TestCIWrongAudience_AlertOnceWhileItLasts`, `TestCIWrongAudience_ForgedTokensRaiseNothing`, `TestCIWrongAudience_TwoConnectionsOneAddress`, `TestCIWrongAudience_ConnectionTurnedOff` |
| R4 | `TestSignedRefusalAlerts_SharedServiceRaisesNothing` |
| R6, R7 | `web/src/features/ci-runners/__tests__/wrong-audience.test.tsx`, `ci-cd-requests.test.tsx`, `web/e2e/specs/52-cicd-lists.spec.ts`, `TestCIListTokenRefusals_CarriesTheUnverified`, `TestCIListTokenRefusals_NoMoreThanTheListOfItsOwn`, `TestCIWrongAudience_OneReadForTheWarning` |
| R8 | `TestAudienceWhiteSpace_*`, `TestCIWrongAudience_PastedWhiteSpaceIsAccepted`, `TestCIWrongAudience_ConnectionsThatDiffOnlyInWhiteSpace` |
| R9 | `TestCIWrongAudience_TextOfTheJob` |
| R10, R11 | `TestCIWrongAudience_TokenTextIsKeptPlain`, `TestRecordRefused_TokenTextOnlyOfTheOwnServer`, `TestCIListUnverifiedRefusals`, `wrong-audience.test.tsx` |
| R12 | `wrong-audience.test.tsx`, `ci-cd-requests.test.tsx` |
| R13 | `TestCIWrongAudience_ExpiredToo` |
| R14 | `TestCILegacyAudience_DB` |
| R15 | `TestCIRefusedTokenText_FitsWhole` |
