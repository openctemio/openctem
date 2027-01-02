### Fixed: pipelines starting at once are no longer refused for valid credentials

- Only refused CI sign-in attempts stay counted; valid sign-ins and valid run
  token calls do not use up the per-address limits.
- Every overload answer (429, and 503 at the concurrency cap) says when to
  come back, spread so callers do not all return at once.
- Waiting for a verdict or an upload is bounded and costs one query loop per
  server; when the places are taken the answer is "still processing" at once.

Docs: docs/architecture/ci-runner-identity.md, docs/specs/ci-busy-hours.md
