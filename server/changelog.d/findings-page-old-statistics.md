### Fixed: the findings list answers after a large import

- After many findings were removed and many new ones imported, `GET /api/v1/findings` could answer `503 QUERY_TIMEOUT` until PostgreSQL renewed its table statistics. The findings of a page are now looked up once, whatever the statistics say, and so are the batches of an export. Content and order are unchanged.
- Docs: none (no change in use)
