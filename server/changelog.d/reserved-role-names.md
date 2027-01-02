### Changed: a custom role cannot take a built-in role's name

- Creating or renaming a custom role to Owner, Administrator, Member, Viewer, Remediator or Remediation lead is refused with a message that says why, in English and Vietnamese and whatever the letter case. Two roles with one name could not be told apart when giving someone access. The API answers 400 with the code `ROLE_NAME_RESERVED`.
- Existing roles keep their names and can still be edited.
- Docs: server/docs/architecture/authorization-matrix.md
