### Fixed: a scanner match on an edge challenge page is held, not reported as a finding

- A nuclei check that decides on status codes alone (for example "JBoss JMX/Web Console - Authentication Bypass via HTTP Verb Tampering", CVE-2010-0738: HEAD answers 200, GET answers 401 or 403) matched every site whose edge protection challenges the GET, and each match became a critical finding. Ingest now screens the HTTP evidence of every scanner finding with the sensors' edge-protection signatures: a challenge or block page, a 429, a 503 or a `Retry-After` answer, and time-based checks, hold the finding (kept with its evidence, out of risk scores, SLA escalation, notifications and tickets until it is checked). This works whatever the sensor's version.
- The verification hold a sensor puts on a finding (`extensions["io.openctem"].verification_hold`) is now read at ingest; it was ignored before.
- A finding reported by a person is never screened. No migration; findings already stored keep their state.
- Docs: server/docs/architecture/held-findings.md
