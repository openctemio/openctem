### Added: a connected AI is told where it can read the code of a finding

- `code_access` of `get_finding` now names the Git host, the project and the page of the file (`source`), and the clone address with the commit (`fetch`), so an application can read the code with a Git tool it already has.
- Both come only for a repository the organization confirmed: by a Git connection, by a CI run with a checked identity, or by a repository entry in its scope. The person must also be allowed to see the repository. Any other repository is called "only a claim of a report".
- Nothing points to the place of a leaked secret or to a file whose name says that it holds secrets.
- Docs: server/docs/specs/mcp-finding-details.md
