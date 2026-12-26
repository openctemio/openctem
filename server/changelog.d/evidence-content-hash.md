### Changed: the content hash of a finding's evidence is that of the masked item

- `content_sha256` of an evidence item (`GET /api/v1/findings/{id}/evidence-items`) is now the hash of the item as the answer shows it, with its values masked. The hash a tool sent with an item is no longer returned (`item.content_sha256`). A script that compared these hashes with its own gets another value.
- The same proof reported again is still kept once, also for evidence stored before the update and after a change of the encryption key.
- The length of a secret found on a page is shown from 16 characters on.
- No setting, no change to stored data.
- **Upgrade note:** A script that compares `content_sha256` of evidence items with its own hash gets another value.
- Docs: server/docs/architecture/finding-evidence.md (ingest flow), server/docs/architecture/rule-packs.md (secrets)
