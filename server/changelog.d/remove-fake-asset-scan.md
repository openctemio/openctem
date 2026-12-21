### Removed: the repository Scan button that queued nothing

- `POST /api/v1/assets/{id}/scan` is removed. The repository Scan button only recorded a "last scanned" time and queued nothing, yet answered "Scan queued successfully". The last-scanned time is now set only by a real scan.
- The Scan row action, bulk action and repository page button are removed. Repositories are scanned through a scan configuration on an asset group.
- Docs: removed the endpoint from the API reference and the authorization matrix; public docs checked separately
