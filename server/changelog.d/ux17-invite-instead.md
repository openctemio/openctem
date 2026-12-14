### Fixed: Add user offers Invite instead for every refusal that an invitation fixes

- Members, Add user: an address outside the organization and an email that already has an account are now refused in the console's own words, in English and Vietnamese, with an Invite instead button, as an address on an unverified domain already was. The button opens the invite form with the address filled in and the typed name shown; before, the raw server sentence was shown and what was typed was lost.
- `POST /tenants/{tenant}/users` marks these refusals: 400 with code `EXTERNAL_NEEDS_INVITATION` for an outside address (it was a plain 400), and `details.reason: account_exists` on the 409 for an existing account. The rules themselves, the statuses and who may add whom are unchanged.
- Docs: none (the refusals and the invitation flow are documented as they are; only the wording and the button changed)
