### Fixed: bulk changes and re-imports of thousands of findings on a busy installation

- Changing thousands of findings at once was about ten times slower than it should be on a busy installation: a bulk status or severity change, a re-import that updates known findings, and background work such as closing findings of a retired asset. A change of 5,000 findings took 26 seconds instead of 2.4. The time no longer depends on what the installation did just before.
- **Upgrade note:** migration `batch_triggers_without_row_matching` replaces five database functions. No data changes and no table is locked.
- Docs: server/docs/development/migrations.md
