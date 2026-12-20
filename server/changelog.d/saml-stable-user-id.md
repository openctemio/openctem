### Security: SAML sign-in identifies people by a permanent user ID

- A SAML connection finds a returning person by a permanent user ID: a NameID in the `persistent` format, or the Microsoft Entra ID object id. The service provider metadata now asks for `persistent` (it asked for `emailAddress`), and the sign-in request names no NameID format.
- A connection created from now on refuses a sign-in whose assertion has no permanent user ID, with the message "set the SAML NameID format to Persistent".
- A connection that exists at the upgrade keeps finding people by email until its configuration is next saved; the console shows a warning on it. Even before that, an account that already has a permanent user ID recorded in the organization is never opened by email alone. The first sign-in with a permanent user ID records it.
- Migration `saml_legacy_email_match` adds one column to `saml_providers` (no data rewritten, no API stop).
- **Upgrade note:** set the NameID format of the OpenCTEM application at your identity provider to Persistent (an ID that never changes, not the email address), then save the SAML configuration in the console. Entra ID connections need no change.
- Docs: server/docs/architecture/saml-sso.md
