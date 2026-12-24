### Changed: an AI analysis works with the rights of the person who asked

- When a person asks an AI agent to analyze a finding, the agent does what both the person and the agent may do. The rights of the agent's owners no longer count for such a run.
- Asking needs the right to comment on findings (`findings:comment`), because the result is written there. The built-in roles that may ask have it; add it to a custom role that has only `ai_triage:trigger`.
- The rights are read again before the answer is applied. When the person lost them meanwhile, nothing is written and the run ends with `requester_not_allowed`; when they cannot be read, with `rights_not_checked`.
- Docs: server/docs/architecture/ai-analysis.md
