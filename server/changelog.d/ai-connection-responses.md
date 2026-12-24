### Added: AI connections in the OpenAI Responses format

- New provider kind "OpenAI Responses server", for an organization's own AI and in the console: OpenAI itself or a gateway that speaks the Responses format, at the address you enter.
- Every request asks the provider not to store it (`store: false`). A server that refuses this gets no question.
- Docs: server/docs/architecture/ai-triage.md (Providers)
