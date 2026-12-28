### Changed: deleting an organization ends the sessions its identity provider issued

- People who signed in through the deleted organization's single sign-on sign in again. Their account and their sessions from other sign-ins stay.
- No new access token is issued for such a session. One already issued ends by itself, after 15 minutes at the latest by default (`AUTH_ACCESS_TOKEN_DURATION`).
- Docs: server/docs/architecture/organization-deletion.md
