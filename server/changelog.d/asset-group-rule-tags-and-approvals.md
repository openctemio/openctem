### Security: asset group rules in tag permissions and scan approvals

- Tags read by the rule of an asset group that a scan or a team uses can now be changed only by people who may edit that rule (`assets:groups:write`, plus `team:groups:write` when a team uses the group). Sensor and connector imports, API keys and MCP tokens can no longer set these tags; the rest of an import is unaffected.
- A scan approval now covers the rule of each target asset group as it was approved. Changing the rule, or the person it runs as, needs a new approval.
- Upgrade note: no migration. Where scan approval is on, a scan that targets an asset group with a rule asks for approval once more after the upgrade. Scans on groups without a rule keep their approvals, and nothing changes where scan approval is off.
- Docs: server/docs/architecture/asset-schema.md (Governing tags)
