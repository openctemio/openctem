### Added: suggested scan windows, SLA policies and finding assignment rules

- Adding a scan window policy, an SLA policy or a finding assignment rule now opens the form with suggestions on top, as the scan approval, team scope and license policy forms already do: Use fills the form, nothing is saved until you save it.
- Scan windows: a blackout on weekdays 08:00 to 18:00 for active scans of the production-like or regulated tags you use and of your critical assets, and no intrusive scans in those hours. Every one reads "Tighten: ...".
- SLA policies: a 14 day cap for known exploited vulnerabilities (first when such findings are open), shorter windows for critical findings when they are open, and a common compliance baseline. Marked "Tighten".
- Finding assignment rules: critical and high findings, and findings on the asset types you have; you pick the team.
- A suggestion an existing policy or rule already covers is left out. Counts cover only the assets and findings you may see.
- New read-only routes `GET /api/v1/rule-suggestions/{scan-window,sla-policy,assignment}`, gated by `scans:read`, `settings:sla:read` and `team:assignment_rules:read`.
- Docs: server/docs/architecture/rule-suggestions.md
