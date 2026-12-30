### Changed: a new organization name cannot hold hidden characters

- Creating or renaming an organization refuses characters nobody sees: direction controls, zero-width
  characters, line breaks, soft hyphens and fillers. Emoji and the joiners that some scripts need
  between letters stay allowed. A name with nothing to see is refused too. Existing names stay as
  they are.
- Docs: server/docs/architecture/organization-settings.md
