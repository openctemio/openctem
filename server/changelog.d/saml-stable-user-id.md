### Behaviour change: SAML sign-in identifies people by a permanent user ID

- A SAML connection finds a returning person by a permanent user ID: a NameID in the `persistent` format, or the Microsoft Entra ID object id. The service provider metadata now asks for `persistent` (it asked for `emailAddress`), and the sign-in request names no NameID format.
- Every connection, including those that exist at the upgrade, refuses a sign-in whose assertion has no permanent user ID, with the message "set the SAML NameID format to Persistent". The first sign-in with a permanent user ID records it.
- Owners keep break-glass (password plus second factor) in an organization that requires SSO.
- Migration `saml_legacy_email_match` adds one column to `saml_providers` (no data rewritten, no API stop).
- **Upgrade note: before upgrading**, set the NameID format of the OpenCTEM application at your identity provider to Persistent (an ID that never changes, not the email address). Without it, SAML sign-ins are refused after the upgrade. Entra ID connections need no change.
- Docs: server/docs/architecture/saml-sso.md
