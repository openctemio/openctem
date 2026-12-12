### Fixed: saved theme and language follow the person

- Theme and language are one setting per person, kept on the account (Account > Preferences). Saved values were shown on the Preferences page of a new browser but not applied, and the user menu, top bar and command menu switches changed only the current browser. Now every signed-in switch saves to the account, the sign-in sets the saved language before the first page (the user block of the sign-in answers carries the saved `theme` and `language`), and the app applies the saved theme and language on every browser from the profile it already loads (no extra request).
- Docs: server/docs/architecture/tenantless-account-space.md
