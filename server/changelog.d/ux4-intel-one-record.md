### Fixed: the CVE lookup, the vulnerability list and emerging threats read one record per CVE

- The threat-intelligence CVE lookup answered with flat figures while its page read nested records, so it always said "not in the CISA KEV catalog" and "no data". The answer now carries the `epss` and `kev` records (model version, feed date, vendor, product, due date) and `enriched_at`, next to the existing flat fields.
- The vulnerabilities list described a CVE the catalog has no row for by what one scanner wrote on a finding (for example "Low 7.5" or "High 2.0"), while the emerging-threat page showed the CVE record's own Critical 9.8. The list now takes the severity and the score together from the catalog row, then the CVE record, and only then from the findings.
- An emerging-threat alert whose CVE the source rejected is closed with the reason `rejected_upstream` on every planner pass, even when the alert was written after the rejection; its detail reports `rejected: true` and the recommended action `no_action` (no "Patch within your SLA"). The alert is resolved, not deleted.
- Docs: server/docs/architecture/emerging-threat-alerts.md describes the rejected-CVE rule.
