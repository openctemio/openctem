### Fixed: a finding shows the package version that was reported last

- When a product is updated and still has the same vulnerability, its finding is now linked to the new version. Until now it stayed linked to the version it was first reported with.
- A report that arrives late and is older than the last sighting no longer replaces the title and other text of a finding.
- A report that names several versions of one package, the linked one among them, leaves the link as it is. In a large report that is processed in parts, this holds within each part.
- Docs: server/docs/architecture/finding-source-records.md
