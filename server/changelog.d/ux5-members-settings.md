### Fixed: Members page for viewers and members, one-time secrets, API key list and settings wording

- Settings > Members no longer shows the full-page error to a viewer or member: a row that arrives without a name or address shows a dash instead of breaking the table.
- One shared guard for every dialog that shows a secret once (API key, invitation link, sensor key and token): Escape, the close button and Done ask "Close without copying?" until the secret was copied, with wording per kind.
- API keys: a key with no name reads "Unnamed key", a last-used time in the future reads "Unknown", an active key with no expiry carries the "Over the maximum" mark (the API sets `exceeds_org_max` for it), and deleting a revoked key says what really happens.
- Adding a person directly on a domain the organization has not verified answers with the code `DIRECT_ADD_NEEDS_VERIFIED_DOMAIN`; the dialog says so in plain words and offers "Invite instead".
- Pending invitations show one date format; Edit team and View details become one "Open team" entry; the delete-role confirm names an unnamed role "Untitled role"; the delete-organization confirm no longer states asset and finding counts that leave some statuses out; the no-access notice for a settings page names the page and the permission "Manage organization settings".
- Docs: none (in-app wording, en and vi; the API change is the new error code on POST /api/v1/tenants/{tenant}/users (400, documented in the swagger description) and the broader `exceeds_org_max` meaning on GET /api/v1/api-keys, both described in the OpenAPI spec)
