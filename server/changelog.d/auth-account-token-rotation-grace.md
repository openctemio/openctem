### Fixed: two tabs refreshing an account-only session at once no longer sign the person out

- `POST /auth/account-token` (the refresh of a session without an organization's token, such as a person with no
  organization or one held back by an organization's two-factor or identity-provider rule) spent the refresh
  token and then issued a successor. Two tabs, or two web servers, refreshing at the same moment looked like a
  stolen token, and the whole session ended. A failure between the two steps left the session with no usable
  token.
- It now rotates atomically with the rotation grace of `/auth/refresh`. A token re-presented by the same browser
  (user agent plus client binding) within `AUTH_REFRESH_REUSE_GRACE` gets the successor already issued, and the
  hand-out is audited (`auth.refresh_grace`, flow `account_token`). Any other reuse still ends the session.
- Docs: server/docs/architecture/session-refresh.md
