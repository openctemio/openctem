### Added: external attack-surface scanning outside the network, results inside

- An organization can link an edge sensor that scans its public scope from the internet and bring the results into
  the platform inside its network. The edge writes signed, sealed pages to a mailbox the organization owns; one of the
  organization's own sensors (grant `collector:edge_sync`) ferries them in signed `connector_sync` jobs (tool
  `edge_sync`) and uploads them with `PUT /api/v2/sensor/commands/{command_id}/sync-objects/{kind}/{seq}`. The
  platform opens and verifies every page itself and makes no outbound connection.
- Only the public scope leaves: the scope document holds public roots and ranges, exclusions, the active subset and
  the pace; internal entries are left out and listed.
- Console API under `/api/v1/integrations/edge-links` (list, get, create, approve, revoke): session only,
  `integrations:read` / `integrations:manage`, step-up for every change, critical audit. Pairing is one code, one
  install command on the edge host and one approval after comparing a 12-digit check.
- Edge reports are evidence: channel `integration`, tool `edge:<adapter>` (reserved), new attribution rule
  `edge_reported` (0.60, medium, never confirms alone); the edge never changes an existing asset, never reopens or
  closes a finding, never moves another source's scan identity; "gone" marks only the edge's own source record stale.
- Migration `20261205040207_edge_links`: tables `edge_links` and `edge_sync_objects`, columns
  `finding_source_records.stale_at` and `stale_reason` (its CHECK is added NOT VALID, then validated by migration
  `20261205040208_edge_links_validate`). The link keys are encrypted with `APP_ENCRYPTION_KEY` and are
  in the rekey registry.
- Concurrency and lifecycle: every write of a link checks its row version (a slow controller pass can never undo a
  revoke or bring wiped keys back); revoking closes the open relay job; a link waiting for approval fails after 24
  hours; an emptied scope seals an idle document so the edge stops; the link limit is checked atomically; the
  install command reads the pairing code from standard input and names the pinned sensor release.
- Docs: server/docs/architecture/external-asm-sync.md, server/docs/rfcs/RFC-159-external-asm-pull-sync.md
