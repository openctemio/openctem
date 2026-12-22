### Added: promote an existing account to platform administrator

- Console > Security > Administrators > New administrator: when the email already has an account, the dialog offers "Promote existing account". A dedicated new account stays the default.
- Only a super admin, with a fresh console code and a reason; making someone a platform owner this way also needs a second super admin's approval (`admin.promote_super_admin`).
- The account must be able to sign in, have a confirmed email and two-step sign-in on. It is emailed a link (72 hours, single use) and accepts on the main site with its own sign-in and a fresh code from its authenticator app. Pending requests are listed under the administrators, where they can be withdrawn.
- A promoted administrator's first console setup also asks a code from the account's own authenticator, the identity provider's MFA never replaces the console's second factor for them, and each of their console sign-ins alerts the other administrators. It can never be an emergency access account.
- Request, acceptance, refusal, withdrawal, expiry, creation and removal are audited at high severity and announced to the administrators. Removing a promoted administrator leaves the account and its organizations as they were.
- `bootstrap-admin promote -email -role -reason` does the same from the host and prints the accept link once.
- Upgrade: migration `admin_promotions` adds one table (no data change, the API need not stop). Installations with `DB_ADMIN_USER` re-run this release's `least-privilege-roles.sql` after migrating.
- Docs: server/docs/architecture/admin-promotion.md
