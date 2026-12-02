### Fixed: deleting a scan profile or workflow no longer detaches the scans that use it

- Deleting a scan profile or a scan workflow that a scan uses is now refused with 409 `SCAN_PROFILE_IN_USE` or `SCAN_WORKFLOW_IN_USE`. Before, deleting a profile silently removed it from those scans, with their quality gate, tool settings and rule sources, and deleting or retiring a workflow left them unable to run (a scheduled scan failed at its next run). Choose another profile or workflow on those scans, or delete them, then delete it.
- Only an owner or admin may delete the organization's default scan profile, as only they may change it. The audit entry of a deleted profile now records its name and settings as they were.
- Docs: server/docs/architecture/scan-targets.md
