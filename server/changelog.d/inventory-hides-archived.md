### Fixed: archived assets leave the inventory list, and Archive can be undone

- Assets > Inventory listed archived assets with the active ones, so after a refused delete and "Archive" the same rows stayed on screen with nothing to show they were archived. With no status selected the list now shows active and inactive assets only; choose the Archived status to see archived ones. Their findings are kept.
- The "Archived N assets" message after a refused delete now has Undo, which restores those assets.
- Docs: server/docs/architecture/asset-deletion.md
