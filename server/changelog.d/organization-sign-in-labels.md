### Changed: organization sign-in buttons say Microsoft, Google or Okta

- The sign-in page names an organization's identity provider by its maker, with its icon. A SAML connection reads "Continue with your organization". The display name typed in the console no longer shows there, and `GET /api/v1/auth/sso/providers` no longer returns it.
- `/login?org=<short name>` has "Not this organization", which opens the ordinary sign-in page.
- Admin console: an identity provider with a pending change reads "Waiting for an owner's approval" instead of "Not set up", with a button that copies the link for the owner.
- Docs: server/docs/how-to/configure-entraid.md
