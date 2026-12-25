### Added: undo the delete of an asset

- Deleting an asset can be undone: the message after it offers Undo, and `POST /api/v1/assets/bulk/reactivate` (`assets:delete`, at most 100 assets) works until the asset is purged after 30 days. The asset returns with its relationships, groups, owners, access, services and components. Before, all of these were lost at once.
- Links whose other end is gone are left out and counted. People who left or are suspended do not get access back.
- Erasing a person also removes them from what is kept of deleted assets.
- A member with a limited data scope can restore only what they deleted themselves.
- Assets deleted before the upgrade cannot be restored.
- Migration `20261224193000_asset_deleted_links`: one new empty table. The API can keep running.
- **Upgrade note:** no action. Assets deleted before the upgrade cannot be restored.
- Docs: server/docs/architecture/asset-deletion.md
