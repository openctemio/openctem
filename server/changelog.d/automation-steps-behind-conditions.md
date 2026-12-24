### Fixed: an automation runs only the steps its conditions lead to

- A live run now follows the same rule as the preview: when a condition leads the other way, every step behind that line is skipped, not only the first, and two conditions one after the other must both hold.
- The preview now shows a step that both sides of a condition lead to, as the run does, and counts every trigger of an automation with more than one.
- The changes a run made before it waited count towards its change cap when it goes on.
- **Upgrade note:** an automation with steps further behind a condition may do less than before: it no longer sends a message, opens a ticket or makes a request when the condition does not hold. Look at the preview of such automations after the upgrade; a step that should always run belongs before the condition or on its own line from the trigger.
- Docs: server/docs/architecture/automations.md
