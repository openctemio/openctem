### Fixed: a capped version match no longer reads as raised

- The caps of a version match (P2 for a potential match, P3 on a provider's shared front end) are now applied while the class is computed, not after. Every recompute used to add a "raised from P2" audit entry and send a priority notification for a class that never changed.
- The priority explanation no longer says a recompute is pending for a capped finding, and shows the cap as the reason. The previews of settings, rules and asset risk changes count capped classes too.
- Changing the severity of such a finding no longer pulls its remediation deadline in to the window of the uncapped class. Deadlines already pulled in are not changed by this.
- Stored classes are unchanged, and audit entries already written are kept.
- Docs: server/docs/architecture/priority-explainability.md
