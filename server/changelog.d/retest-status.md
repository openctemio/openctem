### Added: a connected AI application can ask how its re-checks went

- `get_status` takes kind `retest` with up to 50 re-checks: each one is still running, fixed, still there, or could not be checked and why, with the status of its finding now. Only a check that proved the fix answers "fixed".
- The answer says when to ask again, and only while a re-check still runs. `request_retest` now points to it, where it said not to wait.
- Docs: server/docs/specs/ai-acts.md, server/docs/specs/mcp-connected-work.md, server/docs/architecture/mcp-server.md
