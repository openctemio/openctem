### Fixed: a person disabled in the directory is suspended even when SCIM sends the state as text

- Some directories send `active` as the text `"False"` or `"True"`. The SCIM user endpoints now read it, in create, replace and update; before, the update answered 400 and the person kept access.
- Any other value is still refused and changes nothing.
- Docs: server/docs/how-to/configure-scim-provisioning.md
