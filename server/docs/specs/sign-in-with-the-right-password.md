# Signing in with the right password

- Status: Agreed (all four proposals of "Decisions" were accepted)
- Design: [two-factor authentication](../architecture/user-two-factor-authentication.md),
  [account without an organization](../architecture/tenantless-account-space.md)

## Problem

People report that sign-in stops working after a while "although the password is right". A new password from an
administrator's link helps at once.

What we know: only a password change, a reset and the first-administrator setup write the stored password. An upgrade or
a restart does not, and the way passwords are checked has not changed. So the password that arrives is most likely not
the stored one, or the account is locked and refuses the right one too. **Which of these causes it was is not proven:**

| Possible cause | What the product does today |
|---|---|
| The browser offers an old or another password | The setup, reset and change forms do not tell the password manager which account the new password is for |
| The password was chosen with letters the person did not mean, from a typing method such as Telex or from Caps Lock | Both fields agree behind the dots, and nothing says so |
| The same letters arrive in another Unicode form from another device | They are compared as raw bytes |
| Old failures were still counted, so one mistake locked the account | Failures never expire, and tries during a lock make it longer |

Whether the account was locked can be told afterwards: the audit entry of each refusal says "account locked" or
"invalid credentials".

Solved when each of these is prevented or visible, the administrator can see which one it is, and guessing a password
is not easier than today.

## Requirements

Password managers

- **R1.** The setup, reset and change password forms name the account in a field with `autocomplete="username"`. On the
  two link pages the person sees it, read only.
- **R2.** Every such link carries the address, encoded: made by an administrator, by "Forgot password", by the setup
  mail or by the first setup. The address comes from the link itself, in the fragment after the token. No API answers a token with an address.
- **R3.** The form sends the address with the token. If it is not the token's account, the answer is the one for an
  invalid link, the password stays, and the link still works. An address changed after the link was made does not match
  any more: a new link is needed.
- **R4.** A link without an address works as today, without the field.

Choosing and typing a password

- **R5.** Where a password is chosen, a plain warning appears for letters outside ASCII, for a space at the start or end,
  and for Caps Lock. It never refuses the password and never shows the letters.
- **R6.** Where a password is entered, Caps Lock is shown.
- **R15.** After a refused password, the two sign-in pages say so when the typed password has letters outside ASCII or a
  space at the start or end, as in R5. Before a refusal they say nothing. The browser works it out from what was typed,
  so it is the same for every address and tells nothing about the stored password. A line break is left out by the
  browser, and the server compares a password as it was sent.
- **R7.** A new password is stored in Unicode form NFC. A password is checked as typed and, when its NFC form differs,
  also in that form. Both checks always run, whether the account exists or not and whether the first one matched. It
  counts as one try. The length rules and the 72-byte limit apply to the stored form. Every existing password keeps
  working.
- **R8.** Every refused password on both sign-in pages says that several failures pause sign-in for a while, also with
  the right password, and what to do: wait, use a browser used before, or reset the password. Where the server sends no
  email it names the administrator instead of a reset. The tenant page says it also when the security check is asked
  for. The text is the same for every address.

Lockout (decision D1)

- **R9.** Failures age: each 24 hours without a failure or a lock take away one run of failures
  (`AUTH_MAX_LOGIN_ATTEMPTS`, 5). A completed sign-in, a new password or an unlock still clears them all.
- **R10.** A try during a pause neither counts, nor moves the end of the pause, nor delays the ageing, with a wrong or a
  right password alike. Ageing, counting and pausing are one statement on the database's clock.
- **R11.** A try is counted before it is answered, and only an accepted try is answered as checked (R27). A right answer
  gives its count back.
- **R12.** Wrong password, paused place and unknown address keep the same answer. For an account, paused and wrong do the
  same work: one password check, the same statements, one audit entry. An unknown address writes nothing on an account.

Steady answers

- **R16.** Every refused password sign-in, on `/login` and on the console, answers no sooner than 100 ms after the password
  check ended: unknown address, no local password, wrong password, paused, not active, and a right password refused later.
  A sign-up does the same for a new and an existing address. Counting and the audit entry come before the wait, so the
  next try meets the new count. The wait holds no database connection and ends with the request. A completed sign-in is
  not delayed. When the database needs longer than that, the difference shows again.
- **R17.** A sign-up hashes the password exactly once, for a new and an existing address alike. A name with a control
  character is refused with the same 400 for every address, before the account is looked up; so are the company and the
  note of a request for access.
- **R18.** Sign-ups of one address at the same moment make one account and send one mail; every one of them gets the usual
  answer.
- **R19.** A temporary sign-in pause on an account does not end an administrator's open console session. Suspending,
  deactivating or removing the account ends it on the next request.

Limits by address

- **R22.** A limit counted by address takes an IPv4 address as it is, also when written as IPv4-mapped IPv6, and an IPv6
  address as its /64. The failures that ask for the security check are counted the same way. Logs and audit entries keep
  the address itself.
- **R23.** A sign-in that succeeds does not count against the login limit of its address, and a correct second step does
  not count against that address either. The slot is taken before the check and given back after it, so tries sent at
  the same time are still limited: more than the limit of correct sign-ins at one instant can still be asked to wait.
  Without the shared store each replica counts the same way by itself.

Who counts where

- **R24.** A try is counted where it comes from: a browser the person completed a sign-in on, else the network (R22).
  Each of these places has its own count and pause, with the limit and the ageing of R9. A pause in one place does not
  stop a sign-in from another. A signed-in person's own checks (password change, second factor changes, step-up) have
  counts of their own, one for each kind of proof (password, code, setup code), which only a right answer of that kind
  clears: the right password does not forgive wrong codes. One that is paused pauses all of them.
- **R25.** A place is unknown when it is neither a known browser nor a network a sign-in completed from in the last 90
  days (the newest 10 are kept). All unknown places also share one count on the account, with four times the limit (20)
  and four times the pause. It never stops a known place or a signed-in person. It counts passwords only: second-step
  codes from unknown places share one count of their own on the account, with the limit of one place, which only somebody
  past the first step can reach.
- **R26.** A known browser holds a signed, HttpOnly cookie given after a completed sign-in, for 180 days and at most five
  accounts. It signs nobody in and skips no step. A new password ends it. A client without cookies is placed by its
  network and works as before.
- **R27.** Of tries sent at the same moment, no more than the limit are answered as checked, right or wrong. A try past
  the limit changes nothing and is answered like a wrong password. A count that cannot be made refuses. A recovery code is used up only by a try that is accepted.
- **R28.** Unlock and a new password clear every place of the account. Erasing a person removes their places.

Finding the cause

- **R13.** The service log line of a refused sign-in says why, as a fixed code (`wrong_password`, `account_locked`,
  `unknown_account`, `no_password`), with the account's id when there is one and without the address. The code is in the
  log only: no answer to the person signing in and no metric carries it. What an administrator reads instead is in
  [refused sign-ins stay visible](refused-sign-ins-stay-visible.md).
- **R14.** The console's user page shows, beside Unlock and Reset link: until when new places are refused, the shared
  count of failures that still count, when and why the last counted one happened, and how many places are paused and
  until when. Unlock is offered for a paused place too.

Reset links

- **R20.** A reset link sent by e-mail is kept apart from the link an administrator hands over and from a set-password
  link: asking by e-mail replaces neither. For 15 minutes after a mail, asking again sends nothing and keeps the mailed
  link. After that a new mail replaces the earlier mailed link. A link a platform administrator sends is not held back.
  A mail that could not be sent withdraws its link, so asking again sends at once. The answer to the person asking is
  the same every time and for every address.
- **R21.** A completed reset ends every reset link of the account. Changing the password, changing the e-mail address,
  and deleting or erasing the account end the mailed link.

Given an account with an administrator's link, when its owner or anyone else asks for a reset ten times in 15 minutes,
then one mail is sent and both links work; using one ends the other. Tests: `TestResetLink_*`,
`TestForgotPassword_AFailedSendDoesNotStartTheWait_DB`, `TestPasswordReset_AFailedSendWithdrawsTheLink`.

## Decisions

**D1. How failures age, and tries during a lock.** Today the 5th failure locks for 15 minutes, and each further 5 lock
for twice as long, up to 24 hours. A guesser with many network addresses gets at most 5 checked guesses a day once the
locks are long.

| Option | Checked guesses, long run | For the person |
|---|---|---|
| A. As today | 5 a day | Four old mistakes and one new one lock the account, weeks apart |
| B. 24 quiet hours clear everything | about 22 a day: the short locks start again each time | Old mistakes are gone after a day |
| **C. 24 quiet hours take away one run of 5 (decided)** | 5 a day, plus 5 once for each lock level | The same, except after several locks in a row, which take a day each |

C keeps today's limit, because a day of waiting earns 5 guesses and a day of the longest lock does too.

Each place counts by this rule (R24), so a known place allows 5 tries before its first pause. Unknown places share one
count of 20 (R25), with a first pause of 1 hour that doubles, and 24 quiet hours take away one run of 20: in the long run
about 20 checked guesses a day from unknown places, and none of them stops a known place.

Tries during a lock are not counted. The password of a locked account is refused whatever it is, so such
a try tells a guesser nothing and counting it protects nothing. It only makes the lock longer for the person who tries
the right password again. Counting only the wrong ones is not an option: the length of the lock would then tell which
one was right.

**D2. The address in the link.** Decided: `/reset-password#token=...&email=...`.

| Threat | Answer |
|---|---|
| The address lands in logs or in the Referer | A fragment is not sent to a server. The page removes it from the address bar at once, as it does with the token |
| Somebody else gets the link | Today they can set a password but are not told for which account; with the address they are. The link stays valid once and briefly, two-factor still applies, and the message that carries the link usually shows the person already. **This is the price of the option** |
| A forged link shows another address, so that the browser stores a wrong pair | R3: the server refuses the pair, nothing is stored on the account |
| R3 is used to test addresses | Only the holder of a valid token gets a different answer, about that token's own account. The route keeps its rate limit |
| Script in the address | It is only the value of a read-only field, and is dropped unless it looks like one address |

Alternative without that price: the person types the address. It is not chosen because a typing mistake there makes the
password manager store a wrong entry, which is the problem to solve.

**D3. Unicode form (R7).** Decided: yes. NFC is the form RFC 8265 asks for in passwords. It costs one more check, only
for a password that is not in NFC. Limit: a password stored earlier in another form is only matched as typed then.

**D4. Address in the log (R13).** Today every "audit event" line carries `actor_email`. Decided: for a refused sign-in
that line has no address, and a "sign-in refused" line gives the reason and the account's id. The audit entry keeps the
address.

## Acceptance scenarios

1. **Reset link** (R1, R2): given a link from an administrator, when it is opened, then the form shows the address, the
   field is `username`, and the address bar holds neither token nor address. The same for a setup link and for an
   address with `+`.
2. **Another address** (R3): given a valid token and somebody else's address, then the invalid-link answer, the old
   password stays, and the link works afterwards with the right address. After the account's address changed, the link
   is refused.
3. **Older link** (R4): without an address the form works and has no address field.
4. **Change password** (R1): the dialog carries the signed-in person's address.
5. **Unmeant letters** (R5): a password with Vietnamese letters shows the warning and can be saved. Plain ASCII shows none.
6. **Caps Lock** (R5, R6): the hint comes and goes with the key, at sign-in and where a password is chosen.
7. **Two forms of one password** (R7): chosen in one Unicode form, it signs in from the other, and the reverse. A
   password stored before the change signs in as typed then. One that is over 72 bytes only in the longer form is
   accepted.
8. **Same work** (R7, R12): the number of checks depends only on what was typed. A wrong password and a paused place,
   with a wrong or the right password, run the same statements.
9. **Old mistakes** (R9): given 4 failures and 24 quiet hours, then one more does not lock. After 23 hours it does.
10. **Several locks** (R9): given 10 failures, 24 hours after the lock 5 still count, and the 10th failure locks for 30
    minutes.
11. **During a pause** (R10, R12): ten tries, wrong and right, leave the end of the pause and the count as they were.
    Each answers `INVALID_CREDENTIALS` and is audited.
12. **After the pause** (R10): the right password signs in.
13. **Parallel guesses** (R11, R27): of 20 tries at the same moment, no more than the limit are answered as checked.
14. **Codes** (R9, R10, R25): wrong second-factor and step-up codes pause by the same rule, in their own counts.
15. **Log** (R13): the line says `wrong_password` or `account_locked` with the id, `unknown_account` without one, and
    never the address. The answer and the metric are the same for all three.
16. **Console** (R14): an account with a pause shows until when, the count, and the last failure with its reason. An
    administrator without access to users gets 403 as today.
17. **Refused with a space** (R15): a password typed with a space at the end is refused, then the sign-in page says that it
    ends with a space. A password that is accepted never shows it.
18. **Open console session** (R19): a pause on the account leaves the session working; suspending or deactivating the
    account ends it on the next request.
19. **Office behind one address** (R23): 50 correct sign-ins in a minute all succeed; with and without the shared store.
20. **One IPv6 network** (R22): six wrong tries from two addresses of one /64 are limited; another /64 is not.

## Permissions and isolation

- Who: no new permission. The console page stays with platform administrators, and views stay audited.
- An account belongs to no organization, and `sign_in_doors` has no organization id: nothing of this is shown to an
  organization's administrators.
- What could be abused: see D1 and D2. Somebody who knows an address can pause sign-in from places its owner has not
  used, not from the ones used before (R24, R25); a reset link works also then.
- Places are stored only as keyed hashes, and their rows are bounded (R25, R28). The browser cookie signs nobody in
  (R26).
- Audit: refusals as today.

## Data

- `users.last_failed_login_at` and `users.last_failed_login_reason` (last counted failure), empty at the upgrade. No backfill: a count of
  unknown age on an account that is not locked starts from zero.
- `sign_in_doors`: one row per account and place, holding a keyed hash (never the address or the cookie), the count,
  the end of the pause and, for a network, when a sign-in last completed there. Rows nobody touched for 90 days are
  deleted, and all go with the account. The counts on `users` stay as the shared count. No backfill: after the upgrade
  every place is unknown until a sign-in completes there.
- Stored passwords are not touched.
- Going back to the version before: aged counts are plain numbers there. A password chosen in between with letters
  outside ASCII then only works from a device that sends NFC, which most do.

## Interface

- API: `POST /auth/reset-password` takes an optional `email`. The console's user detail gets `last_failed_login_at` and
  `last_failed_login_reason` (`wrong_password`, `wrong_code`).
- Warning, English: "This password has accented or other non-English letters. If you did not mean to type them, turn off
  your typing method and type it again."
- Space: "This password starts or ends with a space. If you did not mean to type it, remove it."
- Caps Lock: "Caps Lock is on."
- Sign-in refusal, added line: "After several failures, sign-in pauses for a while, even with the right password. Wait,
  use a browser you have signed in with before, or reset your password." Without email the last part is "or ask your
  administrator for a reset link."
- After "Forgot password": "If this address has an account, a link is on its way. If you asked a few minutes ago, use the
  link you already have."

## Out of scope

- Telling a person at sign-in that the account is locked: it would tell a guesser too.
- Administrators' own second factor in the console, which has its own counter.
- Keys and tokens typed on other pages in password fields. A browser may offer to save them as the sign-in password; to
  be measured with this change and handled on its own.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5 | `web`: `password-token-form.test.tsx`, `password-card.test.tsx`, `login-form.test.tsx` |
| R2, R4 | `web`: `link-token.test.ts`, `one-time-setup-link.test.tsx`; `pkg/passwordlink`: `TestURL`, `TestLinksAreBuiltHere`; `tests/unit`: `TestEmailService_*`; handlers and routes: owner setup link, reset link |
| R3, R4 | `internal/infra/http/handler`: `TestResetPassword_AddressOfTheLink_DB` |
| R5, R6 | `web`: `password-input-hints.test.tsx` |
| R15 | `web`: `password-input-hints.test.tsx`, `login-form.test.tsx`; `web/console`: `admin-login.test.tsx`; `pkg/password`: `TestPasswordOuterSpaceCounts` |
| R7 | `pkg/password`: `TestPasswordInTwoUnicodeForms`, `TestPasswordStoredInAnotherFormStillVerifies`, `TestPasswordLimitsApplyToTheStoredForm`, `TestVerifyDoesTheSameWork` |
| R8 | `web`: `login-form.test.tsx` |
| R9 | `internal/app/auth`: `TestSignInLockout_FailuresAge_DB`; `pkg/domain/user`: `TestCountingFailures` |
| R10 | `TestSignInLockout_TriesDuringALock_DB` |
| R11 | `TestSignInLimit_ParallelTries_DB` |
| R12 | `TestSignInLockout_SameWorkForLockedAndWrong_DB` |
| R13 | `TestRefusedSignIn_LogsTheReasonWithoutTheAddress_DB` |
| R14 | `internal/infra/http/routes`: `TestAdminPlatformUser_FailedSignIns_DB`, `TestAdminPlatformUsers_PausedPlace_DB`; `internal/app/auth`: `TestSignInPlaces_DirectorySeesEveryPlace_DB`; `web/console`: `failed-sign-ins.test.tsx` |
| R16 | `TestHold_*`, `TestRefusedSignIn_SameWorkForEveryAddress_DB`, `TestRefusedSignIn_RightPassword_DB`, `TestRefusedSignIn_AfterTheCheck_DB`, `TestRefusedSignIn_CountedBeforeTheWait_DB`, `TestStart_RefusalAfterTheRightPasswordWaits`, `TestSignInAnswers_PastTheLock_DB` |
| R17 | `TestSignUp_SameWorkForEveryAddress_DB`, `TestSignUp_ControlCharacterInName_DB`, `TestSignUpAnswers_SameForUnusualFields_DB`, `TestSubmit_Refusals` |
| R22 | `pkg/httpsec`: `TestNetworkKey`; `internal/infra/http/middleware`: `TestSignInLimit_IPv6NetworkIsOneAddress` |
| R23 | `TestSignInLimit_*`; `internal/infra/http/routes`: `TestConsoleSignInBudget_CorrectSignInsDoNotCount_DB` |
| R24 | `internal/app/auth`: `TestSignInPlaces_OnePlaceDoesNotStopAnother_DB`, `TestSignInPlaces_SignedInChecksAreSeparate_DB`, `TestSignInPlaces_SignInKeepsSignedInCount_DB`, `TestOwnChecks_RightFirstProofKeepsWrongCodes_DB` |
| R25 | `TestSignInPlaces_SharedCountClosesUnknownPlacesOnly_DB`, `TestSignInPlaces_Networks_DB`, `TestSignInPlaces_CodeStepHasItsOwnCount_DB`, `TestSignInPlaces_CodeStepCountIsOnePerAccount_DB`, `TestSignInPlaces_ForgottenNetworksAreRemoved_DB` |
| R26 | `TestKnownBrowserToken`, `TestSignInPlaces_CookieAfterEnrolment_DB`, `TestSignInAnswers_KnownBrowser_DB`; `web`: `sign-in-device-cookie.test.ts` |
| R27 | `TestSignInLimit_ParallelTries_DB`, `TestSignInPlaces_UncountedTryIsRefused_DB`, `TestSignInPlaces_SameCountingStatements_DB`, `TestSignInPlaces_UnplacedTryIsRefused_DB`, `TestSignInPlaces_RefusedRecoveryCodeIsKept_DB` |
| R28 | `TestSignInPlaces_Clearing_DB`; erasure: `internal/infra/postgres`, `tests/integration`: `TestMemberLifecycle_Erase*` |
| R18 | `TestSignUp_AtTheSameMoment_DB`, `TestSignUpAnswers_AtTheSameMoment_DB` |
| R19 | `internal/server`: `TestConsoleSession_FollowsTheAccount_DB` |

In a real Chromium, its own password manager log shows which field it takes as the account and which as the new password,
for each form. The question it then asks the person is drawn by the browser itself and is checked by hand, as are other
password managers.
