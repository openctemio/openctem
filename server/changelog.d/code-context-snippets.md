### Added: SAST findings and data flow steps keep the code around them

- A data flow step stores the lines around it and the line they start at (`finding_flow_locations.context_snippet`, `context_start_line`; CTIS data flow location `context_snippet`, `context_start_line`). `GET /api/v1/findings/{id}` returns them on each `data_flow` location. Producers with the source (openctem-ci, the sensor, after their releases) fill them, and a finding's own `snippet`, `context_snippet` and `context_start_line`, from the scanned tree; semgrep findings, which semgrep without a login sends with the placeholder `requires login`, then show their code. Steps and findings stored before keep what they had until their next scan.
- Docs: server/docs/architecture/code-scanning.md

### Security: credentials in quoted code are masked at ingest

- Every non-secret finding's quoted code (snippet, context, related locations, data flow steps) has credentials masked on receipt (`ctis.RedactCodeSecrets`), whatever the producer. The SAST key does not move: when masking changes a snippet, the hash of the code as received is kept as `snippetHash/v1`, and a producer's `snippetHash/v1` now wins over the hash of the snippet it sends.
- Docs: server/docs/architecture/code-scanning.md
