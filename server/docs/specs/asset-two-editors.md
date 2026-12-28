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
5. **Another organization** (R2)
   - Then the asset is not found, and no value is told

## Permissions and isolation

- Who may do it: unchanged (`assets:write`), inside the data scope.
- Another organization, or an asset out of scope: 404 before anything is
  compared, so the answer tells no value.
- Audit: a refused edit changes nothing and writes nothing.

## Data

- Migration: none. The values are compared in the update statement, on the locked
  row.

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
- An edit of another field that lands in the few milliseconds between the read
  and the write of an edit: the update writes every column of its copy, so that
  other edit is still overwritten. Scenario 2 holds for two open forms, not for
  that moment. Only a compared field is safe there (scenario 4).

## Open questions

| Question | Answer |
|---|---|
| One version number for the whole asset? | No. Scans write an asset all the time; every edit would be refused. |

## Tests

| Requirement | Test |
|---|---|
| R2, R4 | `internal/infra/postgres` `TestAssetTwoEditors_DB` |
| R2, R5 | `tests/unit` asset handler tests |
| R2 isolation | `internal/infra/http/routes` `TestAssetTwoEditors_IsolationAndScope` |
| R1, R3 | web `asset-conflict.test.ts`, `asset-edit-conflict.test.tsx`, `external-page.test.tsx`, `type-form.test.ts` |
