### Fixed: every info match of a template scan is accounted for

- An info match that cannot be stored as an exposure stays a finding of the same report, and the receipt counts it there. The other matches of the report become exposures as before.
- When the database is not reachable while info matches are stored, the import stops and the report runs again, as it already does for assets and findings.
- A report that runs again counts its info matches once on the scan step, and holds content for review once.
- Docs: server/docs/architecture/exposure-taxonomy.md
