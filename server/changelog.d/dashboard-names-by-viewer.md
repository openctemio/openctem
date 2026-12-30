### Security: organization dashboards name only what the reader can open

- Totals on organization dashboards are unchanged and equal for everyone.
- The names in their lists (findings, assets, fix titles, campaigns, attack paths) are now limited, per reader, to items that reader can open. Without the permission for a metric a reader gets its totals only.
- A limited widget carries `names_limited: true`; it never says how much was left out.
- **Upgrade note:** people who hold `dashboards:org:view` or `dashboards:org:manage` and have a limited data scope, or lack `findings:read`, `remediation:read` or `attack_surface:paths:read`, see fewer names than before. No role or permission changes, and no data changes.
- Docs: server/docs/architecture/dashboards.md
