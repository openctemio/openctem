# A person cannot sign in

For platform administrators. The person says the password is right, and the sign-in page answers "Invalid email or
password". The page says the same for a wrong password, a locked account and an unknown address, so that nobody can use
it to test passwords. The console shows you which one it is.

## Find the cause

Open **Customers > Users** in the console, search for the address, and open the account.

| You see | It means | Do this |
|---|---|---|
| No account | The address is spelled differently, or the account does not exist | Check the address with the person |
| **Signs in with** names a provider | The account has no password here | The person uses the provider's or the organization's sign-in button |
| **Failed sign-ins** with "locked until" | Too many failures. Every password is refused until then, also the right one | Wait, use **Unlock**, or send a reset link |
| **Last counted failure**, "wrong password", a few minutes ago, not locked | The password that arrived was not the stored one | Send a reset link |
| **Last counted failure**, "wrong code" | The password was right, the code was not | The person checks the clock of their phone or uses a recovery code |
| No new failure after the person tried again, not locked | The try did not reach this account: another address, or another server | Compare the address in the browser with yours |

A try during a lock is not counted and does not make the lock longer, so "last counted failure" can be older than the
person's last try.

## Unlock or send a link

- **Unlock** ends the lock and clears the failures. The password stays. Use it when the person is sure of the password.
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

## How long a lock lasts

Five failures lock the account for 15 minutes. Each further five lock it for twice as long, up to 24 hours. Five
failures are forgotten for each 24 hours without a failure or a lock, and all of them after a complete sign-in, a new
password or an unlock. `AUTH_MAX_LOGIN_ATTEMPTS` and `AUTH_LOCKOUT_DURATION` set the numbers
([environment variables](../configuration/environment-variables.md)).

## In the service log

Each refusal is one line `sign-in refused` with a `reason`: `wrong_password`, `account_locked`, `unknown_account` or
`no_password` (the account signs in through a provider). It has the account's id when there is one, never the address.
