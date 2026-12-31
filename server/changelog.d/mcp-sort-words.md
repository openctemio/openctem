### Fixed: an AI application can sort findings by SLA status

- `list_findings` over MCP accepts the names it shows elsewhere as a sort: `sla_status` puts the most overdue open findings first, and `cvss`, `epss`, `kev`, `priority`, `first_seen`, `last_seen`, `created` and `updated` work too. They were refused.
- Docs: none (the tool's own description names them)
