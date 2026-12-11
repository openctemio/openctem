### Fixed: creating and leaving an organization

- The starting set picked when creating an organization was ignored: the new organization had every module on. The set now travels with the create request (`module_preset_id` on `POST /auth/create-first-team` and `POST /tenants`) and the server applies it while the organization is new; an unknown set is refused before anything is created.
- When a new organization requires two-factor authentication from its owner, creating it no longer ends the session and sends the owner to an empty sign-in form. `POST /auth/create-first-team` answers 201 with `mfa_required: true` and a rotated refresh token (no access token); the owner sets up the second factor in place and the new organization opens. Setting it up still needs a sign-in within the last 15 minutes.
- Leaving an organization no longer signs the person out. That organization's access ends at once and the sessions its identity provider started end; other sessions stay, also when no organization is left (the person lands in the account space).
- Docs: server/docs/architecture/user-onboarding.md
