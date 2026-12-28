### Added: why an address cannot sign in, for platform administrators

- `GET /api/v1/admin/platform-users` with one whole email address as search, and `GET /api/v1/admin/platform-users/{user_id}`, answer why this address cannot sign in (`sign_in`): no account, signs in with a provider or its organization, no password yet, not verified, locked, blocked, wrong password or wrong code.
- They also count the refused tries that were only in the service log before: a password for an address without a password here, a refused Google, Microsoft or GitHub sign-in, and "Forgot password" without a link. They are kept 30 days, also across an upgrade, with a keyed hash instead of the address and a daily limit.
- The person who signs in gets the same answers as before. Organizations and their administrators see nothing of it.
- Migration `20261228170525_refused_sign_ins`: one new, empty table. The API does not have to stop.
- Docs: server/docs/how-to/a-person-cannot-sign-in.md
