### Fixed: a coverage run scans the targets of the batch that started it

- Coverage, exploration and page monitoring share one managed scan per capability. Each wrote its targets and then started the run by the scan's id, so a run could pick up targets another caller had just written, scanning the wrong hosts and marking the wrong coverage pairs done. The run now takes the targets its own caller wrote.
- Docs: server/docs/architecture/asset-coverage.md
