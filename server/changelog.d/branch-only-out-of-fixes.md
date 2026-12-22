### Fixed: findings on unmerged branches stay out of fixes and threat alerts

- Remediation suggestions, remediation groups (their counts, bulk resolve and campaign progress) and emerging-threat alerts leave out findings seen only on a branch that does not count, like the findings list and the dashboards already do.
- When the default branch or a protected branch sees such a finding, it joins suggestions and groups, and its CVE is planned for an alert within a minute.
- A finding a person already added to a remediation task stays there.
- Docs: server/docs/architecture/branch-only-findings.md, emerging-threat-alerts.md, remediation-tasks.md
