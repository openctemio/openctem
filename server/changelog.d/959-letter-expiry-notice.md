### Added: notice before a letter of authorization ends

- Owners and administrators get an in-app notice 30 days and 7 days before a letter of authorization ends, once each, with the number of scope entries that stop then.
- The revoke dialog says how many scope entries stop.
- `GET /api/v1/scope/letters` returns `entry_count` per letter.
- Upgrade: one nullable column is added to `authorization_letters`; no data changes and the API need not stop. Letters already close to their end get their notice on the first run.
- Docs: server/docs/architecture/authorization-letters.md
