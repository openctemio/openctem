### Behaviour change: an organization on its own AI key is no longer under the platform's monthly token limit

- Calls with the organization's own AI provider key, or on its own AI worker, are never refused for the platform's monthly number and are no longer counted against it. They are counted apart.
- The organization may set its own monthly stop in Settings > AI > Limits; empty or 0 means none, which is the state after the upgrade. An organization that relied on the platform's number to cap the spend of its own key sets that stop now. At the stop, AI work waits; it never switches to the platform key.
- Calls on the platform's AI are unchanged. In the console, the budget of an organization on its own key says it does not apply.
- Upgrade: one migration adds two columns and copies the tokens already used this month by organizations on their own key to the new count. No downtime; the platform's count is not changed.
- Docs: server/docs/architecture/ai-triage.md (Cost controls), server/docs/architecture/limits.md, server/docs/architecture/ai-assistant.md
