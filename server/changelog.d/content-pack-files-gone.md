### Fixed: content packs whose files are gone

- A sensor or a member that asks for a content pack whose stored file no longer exists gets "not found" instead of a server error.
- The platform console shows on Health and Overview how many packs in use lost their files, and the system watch sends a warning.
- Uploading the same content again puts the files back. Before, the upload succeeded and the pack stayed unreadable.
- An upload while the file storage does not answer says so (503 `FILE_STORAGE_UNAVAILABLE`) instead of a general server error.
- Upgrade: one migration adds an empty column to two small tables; the API does not have to stop and no data changes.
- Docs: server/docs/architecture/content-packs.md, server/docs/operations/monitoring.md
