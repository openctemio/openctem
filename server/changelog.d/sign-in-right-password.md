### Fixed: signing in with the right password

- Password links and the change password form name the account, so a password manager stores the new password under the
  right one. The link pages show the address. A link made before the upgrade still works, without it.
- Where a password is chosen, the form warns about accented or other non-English letters and about a space at the start
  or end. Password fields say when Caps Lock is on.
- After a refused password the sign-in page and the console's say the same about the one that was typed.
- A new password is stored in one Unicode form, so the same letters typed on another device match. Existing passwords
  keep working.
- Every refused password on the sign-in page says that sign-in stops for a while after several failures, also with the
  right password.

### Behaviour change: failed sign-ins age, and a try during a lock does not count

- Each 24 hours without a failure or a lock take away one run of failures (`AUTH_MAX_LOGIN_ATTEMPTS`, 5). Before, they
  stayed until the next complete sign-in, so four old mistakes and a new one locked the account.
- A try during a lock is still refused, but no longer makes the lock longer.
- The console's user page shows the failures that still count, and when and why the last counted one happened.
- The service log has a `sign-in refused` line with the reason and the account's id. The `audit event` line of a refused
  sign-in no longer has `actor_email`; the audit entry keeps it. Change a log search that reads it.
- `POST /api/v1/auth/reset-password` accepts an optional `email`. A script that reads the token out of a printed or
  copied link must stop at `&`: the address follows it.
- **Upgrade note:** change a log search that reads `actor_email` from the `audit event` line of a refused sign-in, and a
  script that reads the token out of a copied password link: the link now has `&` and the address after the token.
- **Upgrade note:** migration `20261225105900` adds two empty columns to `users`. No data changes, and the API does not
  have to stop. Failures counted before the upgrade on an account that is not locked start again from zero.
- Docs: server/docs/how-to/a-person-cannot-sign-in.md
