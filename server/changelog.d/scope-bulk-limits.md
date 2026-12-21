### Security: Bulk scope changes count only what you may see and share the scope check limit

- The preview of a change to several scope entries leaves out entries of a private program you are not part of before counting.
- The preview, the change itself, the shared provider list and the entry list filtered by provider now share the per-person and per-organization limit of the scope check (`429` with `Retry-After` past it).
- The shared provider filter reads only address, CIDR and range entries, as id, type and pattern, in one bounded query.
- Docs: docs/rfcs/RFC-054-scope-model.md
