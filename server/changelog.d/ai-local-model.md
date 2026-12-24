### Added: AI with a model in your own network

- Models that think before they answer now work: the thinking is left out of the answer, and gets room of its own instead of cutting the answer.
- Answers in parts (thinking, then text) are read, and a Gemini-compatible address may hold its version anywhere in the path.
- JSON inside a code fence is read, and a model may be named by its folder (`/models/name`).
- A finding too long for the model's window says so with vLLM, llama.cpp and SGLang; the others go on.
- Docs: server/docs/deployment/air-gapped.md (AI with a model in the own network), server/docs/architecture/ai-triage.md
