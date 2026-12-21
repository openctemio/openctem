### Added: owners answer "Yes, mine" or "Not mine", and Needs attention lists what is open

- New `POST /api/v1/assets/{id}/owner-confirmation` and `POST /api/v1/assets/owner-confirmation/bulk` (at most 200 assets): a listed owner, or someone who can edit assets, confirms an asset or says it is not theirs, with an optional note. The asset must be inside the caller's data scope (404 otherwise). "Not mine" never changes the owners: it tells the other owners and the administrators in the app (names only). Every answer is audited as `asset.owner_confirmed` or `asset.owner_disputed`.
- New list filter `owner_confirmation=due|disputed|open` and the Needs attention reason "Owner not confirmed" (`owner_not_confirmed` in the attention summary), with "Yes, mine" and "Not mine" in its bulk bar.
- Docs: server/docs/architecture/owner-confirmation.md
