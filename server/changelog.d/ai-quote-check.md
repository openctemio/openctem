### Changed: a change an AI agent backs with an invented quote waits for a person

- Built-in AI agents: each quote in the evidence is looked for in the field it names, as the model was given it. A verdict or severity with a quote that is not there becomes a comment (`quote_not_found`) instead of changing the finding or filing a request.
- Nothing changes for evidence without a quote, or for results of AI workers.
- Docs: server/docs/architecture/ai-analysis.md, server/docs/specs/ai-explain-finding.md
