### Added: Settings > AI > Data masking can send real data to your own AI model

- Shown when the organization uses its own OpenAI-compatible model: a switch "Send real data to this model" and, once it is on, "Secret values too". Turning one on names the address, asks the administrator to confirm that the model runs under their control, and needs a recent sign-in; turning it off is one click.
- Docs: server/docs/architecture/ai-context-masking.md, server/docs/specs/ai-masking-per-connection.md
