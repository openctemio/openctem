### Changed: The check before a compensating control or business service is changed

- Changing, testing or deleting a compensating control first looks it up in the organization, so every id the
  organization does not have answers "not found".
- When the links of a compensating control or business service cannot be read, the request is refused and nothing is
  changed.
- When the control or service itself cannot be read, the answer is a server error (500) instead of "not found" (404).
- Docs: server/docs/architecture/authorization-matrix.md
