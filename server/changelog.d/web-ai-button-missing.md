### Fixed: Settings > AI says why the AI triage button is missing

- The page names every reason findings show no AI triage button, and what to do: AI triage is off, the AI source is Off, no provider is set up, an own provider that is not allowed or not complete, the allowance is used up, or your role does not include it.
- **Source** says "Not set up" while the platform has no AI provider, also when AI triage is off. It said "Platform AI" before.
- `GET /findings/ai-triage/config` adds `platform_configured`.
- Docs: server/docs/architecture/ai-triage.md
