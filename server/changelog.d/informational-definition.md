### Fixed: An exploited finding of severity none stays in the list

- The findings list with informational findings turned off no longer hides a finding of severity info or none whose priority is P0, P1 or P2.
- Informational now means one thing everywhere it is filtered: severity info or none, and not P0 to P2.
- Docs: server/docs/architecture/dashboard-metrics.md
