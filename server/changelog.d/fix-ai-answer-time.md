### Fixed: a slow AI answer is waited for

- An AI request was given up when the provider had sent nothing for 15 seconds, although `AI_TIMEOUT_SECONDS` allows 60 (and an own server gets at least 120). Models that think first, or run on one's own hardware, often need longer. AI requests now wait for the whole of their time limit; every other outbound request keeps the 15 seconds.
- Docs: server/docs/architecture/ai-triage.md (it already says how long a call may take)
