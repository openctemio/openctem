### Fixed: Two changes of one scope entry at the same time

- When two people change the same scope entry or exclusion at the same time, the later save no longer puts the older status back. It is refused with 409 `SCOPE_ENTRY_CHANGED`, and the page loads the entry again and says that somebody changed it in the meantime. Removing an exclusion follows the same rule. A reminder to the approvers, or the platform asking for a confirmation, does not count as such a change.
- Migration `scope_row_version` adds a `row_version` column to both tables. No row is rewritten.
- **Upgrade note:** a script that changes scope entries or exclusions can get 409 `SCOPE_ENTRY_CHANGED` when somebody changed the entry at the same time: read the entry again and repeat the change.
- Docs: server/docs/specs/scope-concurrent-change.md
