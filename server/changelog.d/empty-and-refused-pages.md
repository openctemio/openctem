### Fixed: empty and refused pages give the true reason

- **Assets** no longer says "No assets in this organization yet" to someone whom the assets are
  simply not shared with. It says that they cannot see any assets yet and whom to ask. The way to set
  up discovery is shown only to someone who may add assets.
- **Members**: the detail of a person who sees every asset says **All** under Visible assets instead
  of 0. The member access report (`GET /api/v1/tenants/{tenant}/members/{id}/access-report`) has a
  new field for it, `full_data`.
- **Teams**: a team that sees every asset says **All** in the list and in its detail instead of 0.
- A page that needs two-factor authentication first says so and links to the set-up, instead of
  "You do not have access".
- A page you may not open keeps the top bar: the menu, search and your account stay in reach, also
  on a phone.
- Docs: web/.claude/patterns.md, server/docs/architecture/authorization-matrix.md
