### Added: Idempotency-Key on "Run now" and quick scan

- `POST /api/v1/scans/{id}/trigger` and `POST /api/v1/scans/quick` accept an `Idempotency-Key` header. A client retry or a repeat of the same request with the same key returns the first answer (`Idempotent-Replayed: true`) and starts no second run. The key is scoped to the organization, the caller, the route and the scan; the same key with another body is refused (422), a key still in flight is 409, and a request that carries the header fails closed (503) when the key store cannot be read. A request without the header is not affected by the key store.
- A repeat is checked again: a caller who has lost `scans:execute` or `scans:write` gets the 403 of the route, and a caller whose data scope no longer reaches the scan's targets gets the refusal a trigger gives (`NO_TARGETS`), not the stored answer.
- Docs: server/docs/architecture/scan-lifecycle.md
