### Security: a broken audit log is told to the platform administrators

- The hourly check of the audit log's hash chain now sends one critical message (e-mail and alert webhook) when entries were changed or removed, and it also walks the administrators' own log. Before, a break was only written to the server log and a metric. The message names no organization, person or entry.
- One replica runs the check. What was told is kept in the platform setting `audit_chain.told`; no migration.
- **Upgrade note:** breaks that already exist (for example from an old version or a restored copy) are told once after the upgrade. The organization's page in the console, tab Audit chain, shows what is wrong with each entry.
- Docs: server/docs/architecture/audit-hash-chain.md
