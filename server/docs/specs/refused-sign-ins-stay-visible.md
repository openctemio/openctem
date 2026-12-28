# Refused sign-ins stay visible

- Status: Agreed (28 December 2026)
- Design: none. Extends [signing in with the right password](sign-in-with-the-right-password.md) (R13, R14)

## Problem

A person says "I cannot sign in". A platform administrator must be able to say why, also some days and an upgrade later.

A wrong password on an account with a password is on the account's page and in the audit log. These refusals are only a
line in the service log, without the address, or nothing at all, and that log goes when an upgrade replaces the
container:

- a password typed for an address that has no account, or whose account signs in through a provider or has no password
  yet. The sign-in reads only accounts with a password here, so its log says `unknown_account` for a Google account too;
- a Google, Microsoft or GitHub sign-in that is refused, for example because the address has no account and sign-up is
  closed;
- "Forgot password" for an address that gets no link.

Solved when an administrator types the address where they already look up people, and reads the reason and what to do.

## Two sources, one answer

1. **The account as it is now** answers most questions: there is none, it signs in with Google, it is locked until
   14:20, it is blocked. This needs no record and cannot be flooded.
2. **A small record of refused tries** adds what the account cannot tell: that somebody tried, how, how often, when.

The first source always works. So a full, failed or expired record costs detail and never the answer.

## Requirements

The answer

- **R1.** When the search in **Customers > Users** is one whole email address, the answer of the list also carries why
  this address cannot sign in: one cause, and the refused tries of the last 30 days, grouped by reason with the number,
  the first and the last time. The account's page carries the same.
- **R2.** The cause is the first that fits: no account; blocked; locked (until when); signs in with a named provider;
  signs in through its organization; no password set yet; address not verified; the last try was another way to sign in
  and was refused; it had a wrong password or a wrong code; nothing found. A try before the last successful sign-in is
  not a cause.
- **R3.** "Nothing found" says that nothing stops the account now. When no try is on record either, the person may have
  typed another address. A mistyped address is not guessed.

The record

- **R4.** Recorded are the refusals listed under Problem, with one of the reasons in "Data". Not recorded: a wrong
  password on an account with a password (already counted and audited), and a reset link an administrator asked for.
- **R5.** Repeats share a row: address, reason and UTC day, with a count, the first and the last time.
- **R6.** The address is never stored, only a keyed hash of it. What is not shaped like one address is not recorded.
- **R7.** Rows go after 30 days (today and the 29 UTC days before it). This is also so when the account is erased: a keyed
  hash of the address then stays up to 30 days.
- **R8.** At most 5,000 new rows a day, and at most 300 a day from one network (/24 or /48) on each server. A row that
  exists keeps counting. Tries that found no room, or whose write failed, are counted for the day, and the answer says
  that the record is not complete.
- **R9.** The record survives a restart, an upgrade and a new container. Up to 5 seconds of tries can be lost when a
  server is killed; a normal stop writes them first.

The person signing in

- **R10.** Every answer (status, code, text) is the one of today.
- **R11.** A refused try does no more work that depends on the outcome than an entry in memory: no statement, no wait.
  Writing happens later, for many tries in one transaction. When the database is slow or refuses, sign-in does not notice.

Who sees it

- **R12.** Only an administrator who may read people in the console (`platform.users.read`). Nothing of it reaches an
  organization, its audit log, its exports or its administrators.
- **R13.** An administrator who may not see console administrators' accounts gets the same answer for such an address as
  for one without an account, and the text says that both are possible.

## Decisions

**D1. How the address is kept: a keyed hash.** It is HMAC-SHA-256 of the lower-case address, with a key derived from
the server's session secret.

| Option | For the administrator | If a database copy leaks | Decision |
|---|---|---|---|
| Plain address | Can browse and spot typing mistakes | Addresses of people who have no account here, and passwords typed in the wrong field | No |
| Masked (`j***@example.com`) | Two people look the same, so no certain answer | Name parts and employers | No |
| Plain hash | Certain answer | Addresses can be guessed offline in minutes | No |
| **Keyed hash** | Certain answer when they type the address, which they have: the person asked them | Nothing without the server's secret | **Yes** |

The price: no list to browse, and after a change of the session secret older rows no longer match (they go within 30
days). A list would also show an administrator addresses nobody asked them about.

**D2. At the cap, new rows are refused and old ones stay.** Removing the oldest instead would let a flood wipe out the
real tries. The cap is per day, so a flood today does not cost tomorrow or yesterday. During a flood the answer still
has its cause (source 1) and says the record is incomplete.

**D3. Not in the audit log.** It is append-only and chained, and anybody on the internet could then grow it without limit.

**D4. Organization administrators see nothing new**, also about their own members. An account belongs to a person who
may be in several organizations, so a refused try can be about another one. An answer for an address outside the
organization would tell whether it has an account. What they see about a member stays as it is.

## Threats

| Threat | Answer |
|---|---|
| Find out who has an account, by answer or by time | R10, R11. The console is the only reader |
| Fill the disk | R8, R7: at most 150,000 rows and 30 day markers, whatever arrives (size under "Data") |
| Fill memory | At most 1,000 waiting groups and 20,000 networks; beyond that a try is only counted |
| One source uses up the day's room | R8, share per network; the sign-in rate limit per address comes first |
| Many networks use up the day's room | D2: that day's detail is lost, and said so. The cause is not |
| Push real entries out of the audit log | D3 |
| Slow down sign-in | R11 |
| Read passwords typed in the address field | R6: only a keyed hash, and only of what looks like an address |
| An administrator tests addresses | Needs `platform.users.read`; the directory's rate limit applies; each search is in the console's activity log |
| Recognise a console administrator's account | R13. One difference stays and is accepted: an administrator who may not see these accounts can type a password for an address on the sign-in page and then find no try in the answer. Only a console administrator can do this, and the search is in the console's activity log |

## Acceptance scenarios

1. **No account** (R1, R2, R4): given an address without an account and three password tries, then the search says there
   is no account, with 3 tries and their times.
2. **Google account** (R1, R2, R4): a password try on an account that signs in with Google, then the cause names Google.
3. **Google refused** (R4): sign-up closed, a Google sign-in of an unknown address answers `SIGNUP_NOT_AVAILABLE` as
   today, and the search shows the refused sign-in. The same for an address that must use its organization's sign-in and
   for one whose account signs in another way.
4. **Forgot password** (R4): no account, a provider account, an organization-managed account and a lapsed domain are
   each recorded. An account that gets its link is not. A link an administrator sends is not.
5. **Locked, blocked, wrong password** (R2): the cause says so; a sign-in after the failure removes "wrong password".
6. **Nothing** (R3): an account in order without tries gives "nothing found". A refused Google sign-in after the last
   sign-in of an account with a password gives "another way was refused"; a sign-in after it gives "nothing found".
7. **Repeats** (R5): 1,000 tries of one address and reason in a day are one row with 1,000.
8. **Not the address** (R6): no column, log line or error holds the typed text. A password typed as address leaves nothing.
9. **Cap** (R8): at the day's cap a new address adds no row, a known one still counts, the day is marked, and the
   answer says so. The next day has room again. Two servers writing at once do not pass the cap.
10. **One network** (R8): after 300 a further address from that network is only counted; another network still gets in.
11. **Old rows** (R7): a row of 31 days ago is not in the answer and is removed.
12. **Upgrade** (R9): a stop writes what waits; a new process with the same secret finds it.
13. **Database away** (R10, R11): a record store that hangs or fails changes neither the answer nor the time.
14. **Same statements** (R11): a password try on an unknown address runs the same statements as before this change.
15. **Who** (R12, R13): a read-only administrator gets 403. An operations administrator who searches for a console
    administrator's address gets the no-account answer without tries; the platform owner gets the real one.
16. **Part of an address** (R1): a search that is not one whole address carries no answer.

## Data

Table `refused_sign_ins`, new and empty: `address_key` (32 bytes), `day`, `reason`, `tries`, `first_at`, `last_at`; key
(`address_key`, `day`, `reason`). It has no organization, no account id, no network address and no user agent.

| Reason | When |
|---|---|
| `password_no_local_password` | A password was typed; no account with a password here had this address |
| `social_sign_up_closed` | No account, and this sign-in may not create one |
| `social_use_organization` | The address signs in through its organization |
| `social_other_sign_in` | The account signs in another way |
| `social_address_unproven` | The provider does not vouch for the address |
| `reset_no_account`, `reset_other_sign_in`, `reset_domain_lapsed` | "Forgot password" sent no link |
| `not_kept` | Day marker, without an address: tries that found no room |

- Size, measured with every day at its cap (150,000 rows): 37 MB with both indexes. A write of 1,000 groups then takes
  26 ms and one lookup 2 ms. Noting a try in memory takes 4 microseconds.
- Migration: one new table. Going back drops it; nothing else depends on it.
- Retention: a keyed hash of the address, with day, reason, count and times, is kept up to 30 days. Erasing an account
  does not delete it: the row does not point to an account, names nobody without the server's secret and the address, and
  runs out by itself.

## Interface

- API: `GET /admin/platform-users` (when `q` is one whole address) and `GET /admin/platform-users/{user_id}` get an
  optional `sign_in` object: `cause`, `account_id`, `auth_provider`, `locked_until`, `last_failure_at`,
  `email_delivery`, `may_be_hidden`, `refused[]`, `records_complete`, `records_available`, `kept_days`. No new route,
  permission or setting.
- Page: the answer is a short box between the search field and the table, and on the account's page. No new page, no
  new field. With "no account", the box takes the place of the empty table's message. Wording:

| Cause | Text | What to do |
|---|---|---|
| `no_account` | No account with this address | Check the spelling with the person, or invite them to their organization. |
| `blocked` | This account is blocked | No sign-in works until an administrator unblocks it. |
| `locked` | Locked until 14:20 after several wrong tries | The right password is refused too until then. Wait, unlock the account, or give the person a reset link. |
| `uses_provider` | This account signs in with Google | It has no password here. Ask the person to use the Google button on the sign-in page. |
| `uses_organization` | This account signs in through its organization | It has no password here. Ask the person to use their organization's sign-in. |
| `password_not_set` | No password has been set for this account | Give the person a reset link so that they can set one. |
| `email_not_verified` | The address is not verified | Send the verification email again. Without email: a platform owner can mark the address as verified. |
| `other_sign_in_refused` | This account has a password, but another sign-in was refused | Ask the person to sign in with the password, then link the other sign-in under Account > Security. |
| `wrong_password` | The last try had a wrong password | Give the person a reset link, or ask them to show the password while they type it. |
| `wrong_code` | The password was right, the code was wrong | Check the clock of the person's phone, or let them use a backup code. |
| `nothing_found` | Nothing stops this account from signing in | Compare the address the person types with this one. They may have typed another. |

- With `may_be_hidden`: it may also belong to a console administrator, only a platform owner sees those accounts.
- Beside it, the refused tries: how, how often, last and first. If the record is not complete, or could not be read, the
  box says so.
- The page shows an answer only for the search it belongs to: not while the next one loads, and not after it failed. A
  cause that the page does not know shows no box, an unknown reason reads "Refused 2 times".

## Out of scope

- "Forgot password" on a server that cannot send email: it stops before it looks at the address, and records nothing.
- Refusals of an organization's own sign-in (OIDC, SAML), for example "not a member": see "Next".
- Requests stopped by the rate limit or the security check before the password is looked at.
- Telling the person at sign-in more than today.

## Next: refusals of an organization's own sign-in

A person with an account and a password uses their organization's sign-in and reads "You do not have access to this
organization" (`error=not_member`). The administrator must find that here too. It is a change of its own. The reasons are
fixed now, and the table takes them without another migration:

| Reason | When | `error` at sign-in |
|---|---|---|
| `organization_not_member` | Not a member, and the organization does not add this address by itself | `not_member` |
| `organization_awaiting_approval` | The membership waits for an administrator | `awaiting_approval` |
| `organization_no_seat` | The organization has no free seat | `no_seat` (SAML: `saml_failed`) |
| `organization_domain_not_allowed` | The address's domain is not allowed or not verified for the organization | `domain_not_allowed` |
| `organization_link_required` | An account with this address must link the sign-in first, or may not (SAML) | `link_required`, `saml_ask_admin` |
| `organization_other_sign_in` | The account signs in another way, or as another person at this provider | `different_method` |
| `organization_address_unproven` | The provider does not vouch for the address | `email_unverified_at_idp` |
| `organization_no_stable_id` | The SAML answer has no permanent id | `saml_no_stable_id` |

- Recorded only after the provider's answer is verified: before that, the address is a claim of anybody. A failed or
  forged answer, a missing address and an expired sign-in are not recorded. One error can carry two of these; "link
  required" is looked for before "domain not allowed".
- New cause `organization_refused`, after "locked": the last try since the last successful sign-in was refused by an
  organization. Without it, "ask the person to use their organization's sign-in" would send them back to the refusal.
- The row does not say which organization. The account's page lists the organizations it belongs to, and the service log
  has the organization's id. Storing it would need a column, and one address could then take more of the day's room.
- An organization's administrator controls its provider and can cause such rows for any address. The caps hold, the
  reason names the organization's sign-in, and the row changes nothing on the account.

## Answered questions

| Question | Answer |
|---|---|
| Keep 30 days? | Yes. It covers "since last week's upgrade" and is the least that does |
| Forget the record when an account is erased? | No, with the retention stated under "Data" |
| Key from the session secret? | Yes. A new secret makes older rows unreadable; another secret to manage would cost more |

## Tests

| Scenario | Test |
|---|---|
| 1, 2, 5, 6, 16 | `internal/infra/http/routes`: `TestAdminSignInAnswer_DB`; `internal/app/auth`: `TestRefusedSignIn_PasswordTries_DB` |
| 3 | `TestRefusedSignIn_Social` |
| 4 | `TestRefusedSignIn_ForgotPassword_DB` |
| Next | `TestRefusedSignIns_TakesTheNextReasons_DB` (the table takes the reasons) |
| 7 | `internal/app/refusedsignin`: `TestRecord_RepeatsShareAGroup`; `internal/infra/postgres`: `TestRefusedSignIns_GroupAndRead_DB` |
| 8 | `TestRecord_NeverKeepsTheAddress`, `TestRecord_WithoutAKeyNothingIsKept`, `TestRefusedSignIns_NoPlainAddress_DB`, `TestWholeAddress` |
| 9 | `TestRefusedSignIns_DayCap_DB`, `TestRefusedSignIns_ParallelWritersKeepTheCap_DB`, `TestRecord_MemoryIsBounded` |
| 10 | `TestRecord_ShareOfOneNetwork` |
| 11 | `TestRefusedSignIns_GroupAndRead_DB`, `TestDaysKept` |
| 12, 14 | `TestRefusedSignIn_SameStatements_DB` |
| 13 | `TestRecord_DoesNotWaitForTheDatabase`, `TestRecord_FailedWriteIsMarked`, `TestAdminSignInAnswer_RecordAway_DB` |
| Interface | `web/console`: `sign-in-answer.test.tsx`, `users-page.test.tsx` |
| 15 | `TestAdminSignInAnswer_ConsoleAdministratorStaysHidden_DB`, `TestAdminSignInAnswer_DB` |
