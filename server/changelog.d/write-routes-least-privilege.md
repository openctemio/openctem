### Security: mutating routes behind a read permission are declared and checked in CI

- Every POST, PUT, PATCH and DELETE route that a holder of only read permissions can reach is now listed in one registry with the rule really applied: a read with a request body that saves nothing, an act on the caller's own record, or a finer check in the handler (a write permission, an ownership or a campaign role).
- A new mutating route behind a read gate fails the build until it gets its least-privilege write permission or a reviewed registry entry; the registry only shrinks.
- No route changes its gate and no role changes its permissions: each of the 54 routes was reviewed and found deliberate.
- Docs: server/docs/architecture/authorization-matrix.md (CI invariants)
