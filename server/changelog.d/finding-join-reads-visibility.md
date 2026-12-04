### Changed: reads that join findings follow the findings list's visibility rules

- The IOC match lists, the risk explanation of an asset, the affected assets of a vulnerability, the catalog's reported-CVE entries, asset group findings and finding counts, same-issue groups, attack path findings and detections show only findings the caller may see: their data scope (assets, or findings assigned to them) and pentest campaign visibility.
- Linking an indicator to a finding (`POST /api/v1/iocs`, `source_finding_id`) requires a finding the caller may see; another answers 404.
- A test lists every repository read of findings and requires the shared visibility rule or a reviewed reason.
- Docs: server/docs/architecture/authorization-matrix.md (Reads that join findings)
