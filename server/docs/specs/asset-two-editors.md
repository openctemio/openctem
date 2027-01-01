# Two people editing one asset

- Status: Building
- Design: none

## Problem

The asset form sends every field, changed or not. Two people who open the same
asset overwrite each other without a word: one saves a description and puts back
the criticality the other one just changed. Nobody is told. It is solved when no
saved value of a person disappears unless another person saw it and replaced it.

## Requirements

- **R1.** An edit changes only the fields the person changed.
- **R2.** When a field holds another value than the one the person saw, nothing of
  the edit is stored and the answer names the field and its current value.
- **R3.** The form keeps what was typed, shows the current value at the field, and
  saving again replaces it.
- **R4.** What a scan writes, and an edit of another field, never refuse an edit.
- **R5.** A caller that does not name what it saw works as before.
- **R6.** A write stores only what it changed: each column, and each property by its
  key, that differs from what it read. What a scan, a rescore or another person
  stored in between stays.

## Acceptance scenarios

1. **The same field** (R2, R3)
   - Given two people who opened an asset with medium criticality
   - When one saves low and then the other saves high
   - Then low stays, the second person reads "Someone else changed this to Low",
     and saving again stores high
2. **Different fields** (R1, R4)
   - Given two open forms of one asset
   - When one saves a description and the other a criticality
   - Then both are stored
3. **A scan in between** (R4)
   - Then the edit is stored
4. **At the same moment** (R2)
   - Given a change that lands between the read and the write of an edit
   - Then the edit is refused, not stored over it
5. **A person and a scan at the same moment** (R6)
   - Given an edit of the description that waits for a scan storing a last seen
     time, a risk score and a property
   - Then the description and all three are stored
6. **Two properties** (R6)
   - Given two copies, one adding a property and one removing another
   - Then both changes are stored
7. **Another organization** (R2)
   - Then the asset is not found, and no value is told

## Permissions and isolation

- Who may do it: unchanged (`assets:write`), inside the data scope.
- Another organization, or an asset out of scope: 404 before anything is
  compared, so the answer tells no value.
- Audit: a refused edit changes nothing and writes nothing.

## Data

- Migration: none. The values are compared in the update statement, on the locked
  row. The statement sets the columns that differ from the copy that was read, and
  puts changed properties into the stored ones.

## Interface

`PUT /assets/{id}`: `expected`, an object of field to the value read ("" for an
empty one). 409 `ASSET_CHANGED`, details `asset_id` and `current`.

## Out of scope

- Tags: an edit adds and removes tags, so two edits do not collide.
- The fields of one asset type (`properties`): only the changed ones are sent and
  merged key by key; two people who change the same one are not told.
- Setting the criticality of selected assets, and adding or removing a tag in
  the list: they send the one value the person chose, which is a decision, not a
  copy of an old value.
- One property that holds a list, changed by two writers at once: the property is
  one value, and the last one stays.

## Open questions

| Question | Answer |
|---|---|
| One version number for the whole asset? | No. Scans write an asset all the time; every edit would be refused. |

## Tests

| Requirement | Test |
|---|---|
| R2, R4 | `internal/infra/postgres` `TestAssetTwoEditors_DB` |
| R2, R5 | `tests/unit` asset handler tests |
| R6 | `internal/infra/postgres` `TestAssetUpdateStoresWhatChanged_DB` |
| R2 isolation | `internal/infra/http/routes` `TestAssetTwoEditors_IsolationAndScope` |
| R1, R3 | web `asset-conflict.test.ts`, `asset-edit-conflict.test.tsx`, `external-page.test.tsx`, `type-form.test.ts` |
