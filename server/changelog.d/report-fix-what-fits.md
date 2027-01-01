### Changed: An AI application reports the fixes that fit, and names the rest

- `report_fix` no longer refuses a whole call because of one finding. The findings that fit are reported as fixed; each other one stays as it is and comes back in `left_out` with the reason: `not_found`, `not_yours`, `not_in_progress` or `rule`. When none fits, nothing changes and the answer is an error.
- Where a person confirms first, the page shows both lists, and the press reports only the findings it showed.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-server.md
