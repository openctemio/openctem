### Fixed: a refused sort says which fields can be used

- Sorting a list by a field it does not have is refused as before, and the
  answer now names the fields to choose from. A field the caller has no
  permission for is not named. The assistant and MCP tool `list_findings`
  also names them in its description, so a client can pick a valid one on the
  first call. The error code and the shape of the answer are unchanged.
- Docs: `server/docs/architecture/list-query-contract.md`.
