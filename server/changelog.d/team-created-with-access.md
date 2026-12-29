### Fixed: an administrator can create a team with access

- Creating a team with an access level failed for every administrator who is not the owner, and a cancelled confirmation left a team without that access. The team and its access are now created in one request: the confirmation is asked first, and nothing is created when it is refused or cancelled.
- `POST /api/v1/groups` accepts `access` (presets and scope mode) and `members`, with the permissions, grant rules and step-up of the calls that set them on an existing team.
- Behaviour change: whoever creates a team with access is no longer put into it, unless they are the organization's owner. They manage it as an administrator.
- Docs: server/docs/specs/team-with-access.md
