### Fixed: A stored change of an asset group is always answered as saved

- When the counts of a group could not be updated, or a new group could not be read back, the request answered with an error although the change was stored, and the audit log had no entry. The change is now answered as saved and has its entry.
- Docs: none
