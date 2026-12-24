### Fixed: A scan names only asset groups the person can read

- Creating, importing or changing a scan, and the previews in the scan form, now treat an asset group outside the person's data access like a group that does not exist. Groups already on a scan stay when it is saved again, and people with access to all assets see no difference.
- Docs: server/docs/architecture/authorization-matrix.md
