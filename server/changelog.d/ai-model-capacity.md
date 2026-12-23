### Fixed: many AI triage requests at the same time no longer fail together

- An AI model now gets only as many questions at once as it can answer, over all API servers. The others wait and are answered in turn. People who ask something themselves come first.
- An analysis that waits is no longer reported as stuck. Only one that started can be; a waiting one ends after 24 hours.
- A question that got no answer in time is sent once more, later, instead of several times in a row.
- While the AI provider is away or overloaded, analyses wait for it instead of failing.
- New setting "Requests at the same time" in Settings > AI (own provider) and in the console (platform AI, or `AI_PLATFORM_MAX_PARALLEL`): 5 for a cloud provider and 2 for an OpenAI-compatible server unless you choose.
- One call to an AI provider may take 60 seconds by default (`AI_TIMEOUT_SECONDS`, was 30), and at least 120 on an OpenAI-compatible server.
- Docs: server/docs/architecture/ai-triage.md (Capacity, Retries)
