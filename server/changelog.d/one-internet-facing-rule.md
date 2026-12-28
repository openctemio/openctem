### Fixed: public assets missing from two internet-facing counts

- A custom query that groups by `internet_facing` or `asset.internet_facing` now answers like the filter of the same name: an asset is internet-facing when its exposure is public or a source reached it from the internet. Before, groups read only the second.
- The exposed services of the attack surface summary count by the same rule, so public services are no longer missing. The number can go up after the upgrade; priorities and grades do not change.
- Docs: server/docs/architecture/easm.md, server/docs/architecture/vulnerability-model.md
