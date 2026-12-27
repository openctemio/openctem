### Changed: an address in answers to AI applications follows the same rule everywhere

- The address of a finding (`target`, `display_title`, `title`) comes without a user name and password, and without the values
  after `?` and the part after `#` unless the application may read details. The names of the values stay.
- `get_finding` says `target_incomplete` when something was left out, so that an agent asks for the address and does not test another one.
- Docs: server/docs/architecture/mcp-server.md
