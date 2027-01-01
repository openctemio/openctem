### Changed: findings show code and scanner text with more kinds of values hidden

- The code lines of a finding and the title, message, description and advice from a scanner now hide credential values in more places: arguments of a call, connection strings, comparisons, default values, SQL statements and commands. The name, the call and the rest of the line stay readable. The same rules apply in the web console, the API, MCP, tickets, notices and exports.
- A finding about a stored credential shows its line with only the value hidden, where the whole value is known to be hidden.
- The evidence of a web check for credentials hides what the check extracted; addresses, paths and versions stay.
- Nothing that is stored changes: findings keep their identity, history and text, and no step is needed after the upgrade.
- Docs: server/docs/architecture/code-scanning.md (values hidden when shown).
