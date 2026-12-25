### Fixed: Two changes of one scope entry at the same time

- When two people change the same scope entry or exclusion at the same time, the later save no longer puts the older status back. It is refused with 409 `SCOPE_ENTRY_CHANGED`, and the page loads the entry again and says that somebody changed it in the meantime. Removing an exclusion follows the same rule.
- Docs: server/docs/specs/scope-concurrent-change.md
