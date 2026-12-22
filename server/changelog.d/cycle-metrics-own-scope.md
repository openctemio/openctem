### Changed: a cycle's figures count only the assets in its scope

- Once a cycle is activated, its time to fix, findings opened and fixed, priority changes, validation coverage and P0/P1 fixed count only findings on the assets frozen into its scope, so a cycle is no longer credited (or blamed) for work outside it. A cycle without a scope snapshot still counts the whole organization.
- The cycle outcome says "Measured on the assets of this cycle". Outcomes evaluated earlier keep their figures and still say they were measured on the whole organization.
- No migration; stored figures of closed cycles are not rewritten.
- Docs: server/docs/architecture/program-metrics.md
