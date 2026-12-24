### Fixed: an AI analysis reads the switches again before it writes

- AI for the organization and the use case are read again when the model has answered, together with the AI agent and the person who asked. When one of them was switched off meanwhile, or cannot be read, nothing is written on the finding. The run says why, and its tokens stay counted.
- An AI agent can be deleted while one of its analyses is running. That run ends and nothing of it is applied.
- Docs: server/docs/architecture/ai-analysis.md
