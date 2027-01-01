### Added: owners who sign in through their company can set up two-factor authentication

- An owner without a password sets up an authenticator after a new sign-in at the
  company's identity provider and a code mailed to their own address, or a setup
  code from a platform administrator (console, when no mail can be sent).
- Such an authenticator counts only in the organization it was set up for.
- One database migration adds tables and columns; existing authenticators work as
  before. The API keeps running during the upgrade.
- After somebody has set up an authenticator for one organization only, do not
  go back to an older server version, or remove those authenticators first.
- Docs: server/docs/architecture/user-two-factor-authentication.md
