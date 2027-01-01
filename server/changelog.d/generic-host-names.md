### Fixed: machines nobody named no longer share one asset

- Hosts that report the name of their image, such as `localhost`, `ubuntu` or `raspberrypi`, all landed on one asset with the findings of every one. A second machine, known by another address or another machine id, now gets an asset of its own, for example `ubuntu#10.0.0.6`, and takes its real name as soon as a report has one.
- Exclusions and scope entries for the name or the address apply to it as before.
- Assets that already collected several machines are not split. The number of assets can grow with the next reports, and new ones count toward the asset limit. No migration.
- Docs: server/docs/architecture/asset-identity-resolution.md, server/docs/specs/generic-host-names.md
