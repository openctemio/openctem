### Added: the organization's audit log shows who entered

- An organization's audit log has an entry when a person enters the organization, once for each session: who, how they signed in, the address and the browser.
- It also has an entry when one of the organization's own sign-in rules (single sign-on, two-factor, a verified address) refuses a member, with the reason. What somebody who is not a member tries is not told to the organization.
- Upgrade: one new, empty table. A session that is open during the upgrade gets its entry at its next token refresh.
- Docs: server/docs/architecture/organization-settings.md
