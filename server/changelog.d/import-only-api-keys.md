### Added: import-only API keys for automated imports

- A service account's API key can be "Import only": it can send scan reports to `POST /api/v1/findings/imports` and read an upload's result, and nothing else (every other route, reads included, answers 403). Create it under Settings > Service accounts > Generate key > Key can: Import only, or `POST /api/v1/service-accounts/{id}/api-keys` with `"access": "import"` (no scopes).
- Only owners and administrators create one; the service account needs a role with Update findings, Manage assets, Import assets and View findings.
- Optional limits: one asset group (findings land only on its assets) and one format or saved mapping (`import_format`, for example `ctis` or `mapping:scanner-x`).
- The key expires (organization maximum, default 90 days, at most a year), is limited to 300 requests per hour by default, never closes findings (`coverage=full` refused), and every import is audited with the key's id and name. Imported hosts are still checked against the organization's scope.
- `openctem import` with `OPENCTEM_API_KEY` works with such a key.
- Upgrade: additive migration (three columns on `api_keys`, default `read`); no downtime, no data change. Rolling the migration back revokes import keys.
- Docs: server/docs/architecture/api-keys.md
