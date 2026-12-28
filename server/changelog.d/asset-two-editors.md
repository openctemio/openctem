### Fixed: two people editing one asset no longer overwrite each other

- Saving an asset sends only the fields you changed. Before, the form sent all of them, so saving a new description put back a criticality someone else had just changed.
- When someone else changed the same field meanwhile, nothing is saved: the field shows the value it has now and keeps what you typed. Save again to replace it. A scan never gets in the way.
- API: `PUT /api/v1/assets/{id}` takes `expected`, the value each edited field had when you read it, and answers 409 `ASSET_CHANGED` with the current values. Without it nothing changes.
- Docs: server/docs/architecture/asset-schema.md
