### Fixed: SCIM group rename keeps its members; SCIM lists page with a cap and filter groups

- Renaming a group from Okta (a `replace` with no path) emptied the group, and the members' roles were then
  re-derived as if they had left it. The rename itself was ignored. A rename from Okta or Entra ID
  (`path: displayName`) now renames the group, keeps its members and reconciles their roles for the new name.
  A members replace with an unreadable id is refused instead of emptying the group.
- `GET /scim/v2/Users` and `GET /scim/v2/Groups` now page with `startIndex` and `count`: the default is 100 and
  the maximum 200, as ServiceProviderConfig advertises, and a negative count returns no resources.
  `GET /scim/v2/Groups` had returned every group, and `/Users` returned every member for `count=-1` or a huge count.
- `GET /scim/v2/Groups` supports `filter=displayName eq "..."` and `externalId eq "..."`, the lookup identity
  providers make before they create a group. Any other filter answers `400 invalidFilter`.
- Docs: server/docs/architecture/scim-provisioning.md
