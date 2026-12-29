### Changed: a new organization name cannot hold hidden characters

- Creating or renaming an organization refuses characters nobody sees: direction controls, zero-width
  characters and line breaks. Existing names stay as they are.
- Docs: server/docs/architecture/organization-settings.md
