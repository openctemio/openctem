### Changed: a new organization name cannot hold hidden characters

- Creating or renaming an organization refuses characters nobody sees: direction controls, zero-width
  characters, line breaks, soft hyphens, fillers and variation selectors, which some emoji contain.
  Joiners stay allowed between letters of a script that needs them. A name with nothing to see is
  refused too. Existing names stay as they are.
- Docs: server/docs/architecture/organization-settings.md
