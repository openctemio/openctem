### Fixed: deleting an asset group no longer deletes the scans that use it

- Deleting an asset group that a scan uses (as its main group or one of its groups) is now refused with 409 `ASSET_GROUP_IN_USE`, for a single delete and in bulk. Before, the delete also removed every scan whose main group it was, with its schedule and approval history and with no audit entry of its own, and left scans that listed the group pointing at a group that no longer existed. Remove the group from those scans, or delete them, then delete the group.
- Docs: server/docs/architecture/scan-targets.md
