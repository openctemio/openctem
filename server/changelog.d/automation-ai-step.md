### Behaviour change: automations ask the AI as their owner

- The step "Run AI triage" needs the owner of the automation to hold `ai_triage:trigger` as well as `findings:write`, with the finding in their data scope. Building or publishing the step needs both too. This is checked when the step asks, right before the call and when the result is used.
- Automations together ask the AI about one finding at most 3 times a day. A person can always ask.
- An automation that starts when an AI run ends and asks the AI again can no longer be saved, switched on or published. Existing ones stay and can be repaired. The end of an AI run no longer starts the automation that asked for it, and an automation that asks the AI runs at most once in a chain of automations.
- When a step of a live automation is refused because of its owner, the administrators get a notice at the first refused run, and the page of the automation names the missing permission and who can fix it.
- Administrators get a notice when the platform pauses an automation because its last 20 runs failed.
- Migrations `20261226100749_ai_runs_responsible`, `20261226130500_ai_runs_automation_cause` and `20261226130501_automations_owner_refused` add empty columns.
- **Upgrade note:** the server counts the live automations with "Run AI triage" whose owner may not ask the AI when it starts (log line "live automations ask the AI with an owner who may not"), and `server doctor` reports the number. Give the owner `ai_triage:trigger`, or let a person who has it switch the automation off and on. Until then the step is refused; after 20 failed runs in a row the automation is paused.
- Docs: server/docs/specs/automation-ai-step.md, server/docs/architecture/automations.md, server/docs/operations/diagnose-and-get-support.md
