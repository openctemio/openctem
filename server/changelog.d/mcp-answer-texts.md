### Fixed: names and error texts sent to AI applications are treated as data

- `list_finding_transitions` returns the moves under `untrusted_data`, like every other tool whose answer holds words people wrote; `status` and `finding_id` are beside it. An application that read `transitions` at the top level has to read `untrusted_data.transitions`.
- The text of a refused call is cleaned of hidden characters and secrets and cut like every result.
- `list_finding_templates` refuses a search over 200 characters, as its schema says.
- An asset list, count or tag read that names no person returns nothing. No shipped screen or API made such a read.
- **Upgrade note:** An AI application that reads `transitions` at the top level of `list_finding_transitions` has to read `untrusted_data.transitions`.

Docs: server/docs/architecture/mcp-server.md
