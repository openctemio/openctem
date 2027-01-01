### Added: An organization prepares, tests and turns on its own sign-in (API)

- An administrator saves a sign-in setup for Microsoft Entra ID or Google Workspace and tests it. An owner reviews it and turns it on with the code of their authenticator app, or sends it back.
- Before a replacement is turned on, the review also shows the domains, admission, role and on or off state the connection keeps. A change to any of them after the review refuses the turn-on.
- Owners are told when a tested setup waits for them; the preparer is told when it is sent back. Every step is written to the audit log.
- The upgrade adds a table. The server does not have to stop, and no existing data changes.
- Docs: server/docs/specs/organization-sign-in-own-provider.md
