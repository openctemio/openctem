### Fixed: A stored change of an asset group is always answered as saved

- When the counts of a group could not be updated, or a new group could not be read back, the request answered with an error although the change was stored, and the audit log had no entry. The change is now answered as saved and has its entry.
- A group rule that was saved but could not be applied is in the audit log too, and the entry says so. The request still answers with the error, and the hourly recompute applies the rule.
- Docs: server/docs/architecture/smart-asset-groups.md
