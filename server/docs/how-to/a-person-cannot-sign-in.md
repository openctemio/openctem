# A person cannot sign in

For platform administrators. The person says the password is right, and the sign-in page answers "Invalid email or
password". The page says the same for a wrong password, a locked account and an unknown address, so that nobody can use
it to test passwords. The console shows you which one it is.

## Find the cause

Open **Customers > Users** in the console and search for the whole address. A box says why this address cannot sign in
and what to do next, and which tries were refused in the last 30 days: how, how often, first and last. This holds for an
address without an account too, and after a restart or an upgrade. **Open the account** leads to the account, where the
same box is above the details.

| The box says | It means | Do this |
|---|---|---|
| No account with this address | The address is spelled differently, or the account does not exist | Check the address with the person, or invite them |
| Signs in with a provider, or through its organization | The account has no password here | The person uses the provider's or the organization's sign-in button |
| No password has been set | The person never chose a password | Give them a reset link |
| The address is not verified | The person has not opened the verification email | **Resend verification**, or **Mark email verified** when the server cannot send email |
| This account is blocked | An administrator blocked it | The reason is on the account's page. **Unblock account** ends it |
| New places are refused until a time | Too many failures from places this person has not used. Sign-ins from such places are refused until then, also with the right password; a browser or network they signed in from before still works | Wait, use **Unlock**, or give the person a reset link |
| Another sign-in was refused | The account has a password, and the last refused try was with Google, Microsoft or GitHub | The person signs in with the password, then links the other sign-in under **Account > Security** |
| The last try had a wrong password | The password that arrived was not the stored one | Give the person a reset link |
| The code was wrong | The password was right, the code was not | The person checks the clock of their phone or uses a backup code |
| Nothing stops this account | No try since the last sign-in reached this account: another address, or another server | Compare the address in the browser with yours |

The same answer is in the API: `GET /api/v1/admin/platform-users?q=person@example.com`, field `sign_in`.

A try during a lock is not counted and does not make the lock longer, so "last counted failure" can be older than the
person's last try.

## Unlock or send a link

- **Unlock** ends the lock and every pause and clears the failures. The password stays. Use it when the person is sure of
  the password.
- **Copy reset link** is there while the server cannot send email. It works once, for one hour. Give it to the person
  over a channel you trust: anyone who has it can set the password. When email works, the person uses **Forgot
  password** on the sign-in page. A new password also ends the lock.
- The link names the account. If the account's address changes after you made the link, make a new one.

## When it happens again with the right password

These are the usual reasons. Ask the person to use the eye button in the password field and look at what is in it.

- **The browser filled in another password.** It may have stored an old one, or one of another account. The person
  deletes the entry in the browser's password manager, types the password once and lets the browser save it.
- **A typing method for another language was on.** It changes letters while they are typed. The form warns about such
  letters when a password is chosen, and at sign-in after a refusal.
- **Caps Lock.** The password field says when it is on.
- **A space** was copied with the password. The form says so in the same two places.

## How long a pause lasts

Wrong tries are counted where they were typed: a browser or a network the person has completed a sign-in from.

- Five failures there pause sign-in from that place for 15 minutes. Each further five pause it for twice as long, up to
  24 hours. Five failures are forgotten for each 24 hours without a failure or a pause.
- All places the person has never signed in from share one count: 20 failures pause them for an hour, then longer in the
  same way. Twenty failures are forgotten for each quiet 24 hours. The box shows this as "New places are refused until".
- The codes of the second step from such places, and the checks made while signed in (password change, second factor),
  each have a count of five of their own.
- The account's page shows "Places on hold" with the latest end, and offers **Unlock** for it too.
- **Unlock** and a new password clear every count. A completed sign-in clears the count of the place it came from, not
  the shared one.

`AUTH_MAX_LOGIN_ATTEMPTS` and `AUTH_LOCKOUT_DURATION` set the numbers
([environment variables](../configuration/environment-variables.md)).

## In the service log

Each refusal is one line `sign-in refused` with a `reason`: `wrong_password`, `account_locked`, `unknown_account` or
`no_password` (a local account without a password yet). A password typed for an account that signs in with Google also
says `unknown_account`: this sign-in reads only accounts with a password here. The line has the account's id when there is
one, never the address.

## What is recorded about refused tries

`sign_in.refused` counts only tries that leave nothing on an account: a password for an address without a password here, a
refused Google, Microsoft or GitHub sign-in, and "Forgot password" without a link. A wrong password on an account with a
password is on the account's page and in the audit log. Refusals of an organization's own sign-in are not recorded yet.
While the server cannot send email, "Forgot password" does nothing for any address and is not recorded either.

- The address is stored only as a keyed hash, so there is no list to browse: you type the address the person gave you. A
  text that is not one address is not recorded.
- Anybody can cause such tries, so there is a limit: 5,000 new addresses and reasons a day, and 300 a day from one
  network on each server. After that, new ones are only counted for the day, and known ones keep counting. The answer then
  says that some tries were not recorded (`records_complete: false`). The cause is still right, because it comes from the account and not from the record.
- Rows go after 30 days, also when the account is erased: until then a keyed hash of the address stays.
- A new session secret (`AUTH_JWT_SECRET`, or `APP_ENCRYPTION_KEY` when the first is not set) makes older rows
  unreadable.
- Only an administrator who may read people sees this, no organization does. If you may not see the accounts of console
  administrators, their address gets the same answer as one without an account, and the box says that both are possible
  (`may_be_hidden`).
