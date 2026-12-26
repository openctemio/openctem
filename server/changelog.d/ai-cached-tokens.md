### Fixed: input tokens include what the AI provider had in its cache

- In the Claude format a provider leaves cached tokens out of the input tokens. They are now added, so the monthly limit holds when a provider or gateway caches. For the OpenAI and Gemini formats the count does not change.
- The server now reads how much of the input came from the cache and how much was written to it. Nothing is stored or shown yet, and nothing changes in what is sent to a provider.
- Docs: server/docs/specs/ai-cached-tokens.md
