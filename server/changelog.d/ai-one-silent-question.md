### Fixed: one question the AI never answers no longer slows the others

- The number of requests at the same time is halved after a refusal for overload, or when at least two different questions got no answer in time and few others were answered. One such question alone changes nothing.
- Docs: server/docs/architecture/ai-triage.md (Capacity)
