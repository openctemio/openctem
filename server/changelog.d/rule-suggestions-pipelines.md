### Added: suggested CI gate policies and ticket routing rules

- Adding a repository or business unit gate policy now offers suggestions on top of the form when the organization's policy lets more through: a repository policy that fails on high and above and on known exploited findings, first for the repositories with the most open critical or high findings and no policy of their own. Every one reads "Tighten: ..."; when the organization's policy is already as strict, nothing is suggested.
- The ticket routing rules of a ticketing integration now offer conditions to route by (critical and high findings, findings on external, cloud, partner, vendor or unmanaged assets, findings on critical assets), with the open findings each matches; Use adds the rule and you pick the project. A condition an existing rule already uses is left out.
- The routing rules dialog is now translated (English and Vietnamese).
- New read-only routes `GET /api/v1/rule-suggestions/ci-gate` (`scans:ci:read`) and `GET /api/v1/rule-suggestions/ticket-routing?integration_id=` (`integrations:read`; another organization's integration, or one that is not a ticketing integration, answers 404). Counts cover only the findings you may see.
- Docs: server/docs/architecture/rule-suggestions.md
