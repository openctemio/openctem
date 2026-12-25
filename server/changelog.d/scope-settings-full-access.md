### Behaviour change: the scope settings need access to all assets

- A member who sees only part of the assets can read the scope settings but no longer change them, also when they may approve scope targets. The settings decide for the whole organization, for example whether addresses join the scope by themselves. Owners and administrators can always change them.
- The settings are changed in the console. As before, an API key cannot change them.
- API: `PUT /scope/settings` answers 403 `SCOPE_SETTINGS_NEED_FULL_ACCESS`.
- Docs: server/docs/architecture/authorization-matrix.md
