### Security: connected applications follow password, two-factor and SSO changes more strictly

- A password change or reset, a change of two-factor and "sign out everywhere" end the person's connected applications by themselves: the time of the change is checked on every request. The clean-up runs apart from the browser request, tries again, and a failure is in the audit log.
- A password reset stores the new password before it signs out the other sessions.
- Turning on two-factor for an organization ends the connected applications of the members it covers who have no second factor. The settings page shows the number first, and offers to revoke their API keys too (kept by default). The rule is also applied when an application connects or renews its access, so connections from before the upgrade end at their next renewal.
- Turning on Require SSO reports how many API keys and connected applications ended, or that it failed and can be tried again.
- An approval and the connection it gives are stored in one step.
- For application developers: after a `server_error` from the token endpoint the same authorization code can be used again until it expires. A connection ended by one of these rules answers `401` at the endpoint and `invalid_grant` at the token endpoint, as before.
- **Upgrade note:** where two-factor sign-in is already required, an AI application connected by a member who has not set it up stops within about 10 minutes of its next use after the upgrade. The member sets up two-factor and connects the application again. The same happens once to a member who has a password but signs in at your identity provider, and to members of your identity provider if you require it to prove two-factor and they have no authenticator here. Everyone else notices nothing. API keys keep working.
- New for the settings page: `GET /api/v1/organization/settings/security/two-factor-impact` (owner) counts what a two-factor rule would end.
- New columns `users.credentials_changed_at`, `approved_at` and `second_factor` on `mcp_oauth_requests` and `mcp_oauth_grants` (migration `connection_approval_and_credential_time`).
- Docs: docs/architecture/mcp-authorization.md, docs/architecture/authorization-matrix.md
