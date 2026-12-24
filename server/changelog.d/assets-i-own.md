### Added: a Mine view on the asset list, and "Assets I own" on My work

- The asset list's Views menu has a starter view "Mine". It lists the assets on which you are a primary or secondary owner by name, with the list's usual columns, filters and phone layout. A group's ownership and the stakeholder, informed and regulatory kinds do not count.
- With nothing owned, the list says how a person becomes an owner and offers to show every asset.
- My work links to "Assets I own" with the count, when you have `assets:read` and own at least one asset. The count and the list come from the same read.
- API: `GET /api/v1/assets?owned_by=me`, also in the stats and count reads and in query text (`owned_by = me`). `me` is the only value: an id or any other value is refused (400), and so is a request without a person. A saved or shared view means whoever opens it. The data scope still applies. No migration.
- `GET /api/v1/me/assets` is unchanged. Its description now says it lists the assets you may see (your data scope), not the ones you own.
- Docs: server/docs/specs/assets-i-own.md, server/docs/architecture/asset-ownership.md, server/docs/architecture/my-work.md
