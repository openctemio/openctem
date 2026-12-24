### Changed: an API key says how many assets it will see

- A key sees the assets of its owner's teams, not everything an administrator sees, so the key of an administrator without a team returned nothing and gave no reason. The dialog now says "This key will see 0 assets" with the reason, and the list marks such keys. What a key may read has not changed.
- The key dialog of a service account says the same for that account.
- New read-only addresses `GET /api/v1/api-keys/reach` and `GET /api/v1/service-accounts/{id}/api-keys/reach`, and the field `visible_assets` in the list.
- Docs: server/docs/architecture/api-keys.md
