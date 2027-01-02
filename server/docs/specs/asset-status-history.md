# Every status change of an asset leaves the same record

- Status: Building
- Design: [change-detection.md](../architecture/change-detection.md), [via-label.md](../architecture/via-label.md)

## Problem

Somebody opens an asset that is archived and asks who did it, and why. When it was changed on its own, its history shows
the change but not the person. When it was changed together with others, its history shows nothing: only one entry in the
audit log lists the assets, and that log is not open to everybody who works with assets. It is solved when the history of
the asset answers both questions, whichever way the change was made.

## Requirements

- **R1.** A bulk status change writes one history entry for each asset it changes, with the status before and after. The
  entry is the same as the one a change of a single asset writes.
- **R2.** The entry names the person who made the change.
- **R3.** Both ways accept an optional reason (at most 500 characters) and store it in the entry and in the audit log.
- **R4.** When an AI agent or an API key made the change, the entry carries its label, and the API returns it as `via`.
- **R5.** The change and its entries are stored together: either all of it or nothing.
- **R6.** An asset that already has the status gets no entry.
- **R7.** Assets outside the caller's data scope or of another organization get no change and no entry, and count as failed.

## Acceptance scenarios

1. **Bulk change** (R1, R2, R3, R5)
   - Given an active and an inactive asset
   - When a person archives both with the reason "Decommissioned"
   - Then each has one entry from its own old status to archived, with the person and the reason
2. **Single change** (R1, R2, R3)
   - When a person archives, deactivates or activates one asset, with or without a reason
   - Then its entry has the same fields as in scenario 1
3. **Nothing to change** (R6)
   - Given an asset that is already archived
   - When it is archived again, alone or with others
   - Then it gets no second entry
4. **Outside the scope** (R7)
   - Given a member who may see one of two assets
   - When they archive both
   - Then one is archived with an entry, the other is unchanged without one and counts as failed
5. **Another organization** (R7)
   - When a caller of another organization names the asset
   - Then nothing changes and no entry is written
6. **An API key** (R4)
   - Given an API key of a person
   - When it archives assets
   - Then the entries name that person and carry the key's label, also in the answer of the API (a key without a person sees
     no assets, so it changes none)
7. **Reason too long** (R3)
   - Then the answer is 400 and nothing changes

## Permissions and isolation

- Who may do it: unchanged, `assets:write`.
- Data scope and other organizations: unchanged (R7). The statement carries the organization of the caller.
- What could be abused, and what stops it: the person and the label come from the credential, never from the request. The
  reason is text of a person and is returned as text.
- Audit: `asset.status_changed` and `asset.bulk_status_changed` as before, with the reason when there is one.

## Data

- Migration: `asset_state_history` gets the nullable column `via_id` with the triggers every labeled table has, and a
  partial index. No row is rewritten.
- Existing data: unchanged. Entries that were never written cannot be restored; the audit log still lists those changes.
- Size: a bulk change takes at most 100 assets, so at most 100 entries in one statement.

## Interface

- `POST /api/v1/assets/bulk/status` takes `reason`. `POST /api/v1/assets/{id}/activate`, `/deactivate` and `/archive` take an
  optional body `{"reason": "..."}`.
- The history lists return `via` on an entry an AI agent or an API key made.

## Out of scope

- Asking for a reason in the console. Later: the console may ask for it when an asset is archived.
- Keeping a status a person set when a later report sees the asset again.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R5, R6 | `internal/infra/http/routes` `TestAssetStatusHistory_BulkAndSingleAlike_DB` |
| R3 | `TestAssetStatusHistory_ReasonTooLong_DB` |
| R4 | `TestAssetStatusHistory_KeyLabel_DB`; `internal/infra/postgres` `TestViaLabel_GuardFollowsTheSchema` |
| R7 | `TestAssetStatusHistory_ScopeAndOrganization_DB` |
