### Changed: switching AI off or pausing it also holds for an AI triage that is running

- When AI, its module, its use case or the AI work is turned off or paused while the model answers, the result is kept as a suggestion and says why. It files no request and starts no automation. Its tokens are counted.
- While changes without a person are paused, AI triage files no false-positive request. Automations get the result marked for review.
- Docs: server/docs/architecture/ai-triage.md, server/docs/architecture/ai-autonomy.md
