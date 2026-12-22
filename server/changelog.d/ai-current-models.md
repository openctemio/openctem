### Fixed: AI features work with the current models of each provider

- Anthropic: a temperature is no longer sent, which current models refuse, and the answer has room for the model's thinking (Google too). A busy or failing provider is asked again with the whole request; before, the second try was empty.
- OpenAI: a model that refuses `max_tokens` or `temperature` gets the request in the form it takes.
- An answer that was cut off or that the provider declined is no longer read as a result: AI triage and AI agents say so and keep nothing of it. Its tokens count toward the monthly limit.
- A model the provider no longer has is named in the message of a failed triage, with who changes it and where. The connection test in Settings > AI says it too.
- When no model is named, `claude-sonnet-5-6`, `gpt-6-luna` or `gemini-3.8-flash` is used instead of models that are retired or about to be. An installation on OpenAI or Google without `AI_PLATFORM_MODEL` now gets a model of that provider.
- **To do if you set `AI_PLATFORM_MODEL`**: your value is kept, so check that the provider still has that model. `claude-sonnet-4-20250514`, the former default, no longer works: remove the variable to use the new default, or name a current model, then restart the API. The same goes for a model chosen in the platform console or by an organization in Settings > AI: nothing is changed for you.
- Docs: server/docs/architecture/ai-triage.md, server/docs/configuration/environment-variables.md
