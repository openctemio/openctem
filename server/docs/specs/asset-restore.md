# Undo the delete of an asset

- Status: Building
- Design: [asset deletion](../architecture/asset-deletion.md)

## Problem

A person who deletes the wrong asset cannot take it back. The row is kept for
30 days, but its relationships, groups, owners and services are deleted at
once, so even a manual repair gives back an empty shell. It is solved when a
delete followed by a restore changes nothing.

## Requirements

- **R1.** A deleted asset can be restored until it is purged, under its name.
- **R2.** It has every relationship, group, owner, access grant, business link,
  control, identifier, service, component and child it had, unchanged.
- **R3.** A link whose other end is gone does not come back; the answer says how
  many.
  When the other end was merged into another asset meanwhile, the link leads to
  the asset that was kept.
- **R4.** Nobody gains access they no longer have a right to: a person who left
  or is suspended does not get ownership or access back, also when they were
  invited again after the delete.
- **R5.** When another asset has the name, nothing changes and the answer says
  why.
- **R6.** After a delete in the console, the message offers Undo.
- **R7.** Erasing a person removes them from what is kept of deleted assets, in
  every organization. The assets can still be restored.
- **R8.** Nothing a kept link points at can stop the restore: every foreign key
  of a kept row is checked or emptied, also one added by a later migration.

## Acceptance scenarios

1. **Delete and restore** (R1, R2)
   - Given an asset with relationships, a group, an owner, a service and a child
   - When a person deletes it and restores it
   - Then all of them are as before, and the asset is in the lists again
2. **The other end is gone** (R3, R4)
   - Given a deleted asset; its group was deleted and a person with access was suspended
   - When it is restored
   - Then the rest is back and the answer counts two links left out
3. **Both ends deleted** (R2)
   - Given two linked assets that were both deleted
   - When both are restored, in any order
   - Then the link is back after the second one
4. **Name in use** (R5)
   - Given a deleted asset and a new asset with its name
   - When the deleted one is restored
   - Then it stays deleted, its kept links stay, and the answer is `name_in_use`
5. **Undo in the console** (R6)
   - Given a person who just deleted one or several assets
   - When they choose Undo
   - Then the assets are back and the list is refreshed
6. **The other end was merged** (R3)
   - Given a deleted asset that was linked to a second one, which is then merged into a third
   - When the first is restored
   - Then it is linked to the third, and no link was left out
7. **A person was erased** (R7)
   - Given a deleted asset that a person owned, and one to which they gave a colleague access
   - When the person is erased, by the organization or with their own account
   - Then no kept row names them, and the colleague has the access again after a restore

## Permissions and isolation

- Who may do it: `assets:delete`, the permission of the delete.
- Data scope: a deleted asset has no scope rows. A person with a limited scope
  restores only what they deleted themselves; any other id is `not_found`.
- Another organization: `not_found`, like an unknown id.
- What could be abused: restoring to regain access that was taken away (R4), or
  to learn the name of an asset outside the scope (the answer has no name).
- Audit: `asset.restored` with the name and the number of links left out.

## Data

- Migration: one new empty table, `asset_deleted_links`, removed with the asset
  by the purge.
- Existing data: unchanged. Assets deleted before the upgrade cannot be restored.
- Size: one row per link of a deleted asset; a repository with many packages has
  the most.

## Interface

- `POST /api/v1/assets/bulk/reactivate` with `asset_ids` (1 to 100); answers
  `restored` (`id`, `name`, `left_out`) and `failed` (`id`, `reason`).
- Undo in the message after a delete. The dialog no longer says that a delete
  cannot be undone.

## Out of scope

- A page that lists deleted assets.
- Restoring after the purge.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R4 | `internal/infra/postgres` `TestAssetRestore_KeepsWhatItWasLinkedTo`, `TestAssetRestore_BothEndsDeleted` |
| R5 | `internal/infra/postgres` `TestAssetRestore_NameTakenAndPurge` |
| R3 (merged) | `internal/infra/postgres` `TestAssetRestore_NeighbourMerged` |
| R7 | `internal/infra/postgres` `TestAssetRestore_ErasedPerson` |
| R8 | `internal/infra/postgres` `TestAssetRestore_EveryForeignKeyIsChecked` |
| Permissions, audit | `internal/infra/http/routes` `TestAssetRestore_WhoMayUndoADelete` |
| R6 | `web` `features/assets/lib/__tests__/safe-delete-undo.test.ts` |
