### Fixed: AI features work with the current models of each provider

- Anthropic: a temperature is no longer sent, which current models refuse, and the answer has room for the model's thinking. A busy or failing provider is asked again with the whole request; before, the second try was empty.
- OpenAI: a model that refuses `max_tokens` or `temperature` gets the request in the form it takes.
- When no model is named, `claude-sonnet-5-6`, `gpt-6-luna` or `gemini-3.8-flash` is used instead of models that are retired or about to be. Name a model in the AI settings or `AI_PLATFORM_MODEL` to keep another.
