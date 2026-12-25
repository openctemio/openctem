### Fixed: The audit log names the person for every scan action

- Activating, pausing, disabling and deleting several scans at once now records who did it, one entry for each scan. Before, these entries had no person.
- "Save as scan" writes an entry. An entry about a refused target names who asked, also for scan commands.
- Docs: server/docs/architecture/security-overview.md
