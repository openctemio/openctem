### Fixed: an automation runs only the steps its conditions lead to

- A live run now follows the same rule as the preview: when a condition leads the other way, every step behind that line is skipped, not only the first, and two conditions one after the other must both hold.
- The preview changes too: preview, simulate and live runs now share one rule. A step that both sides of a condition lead to over steps of their own was missing from the preview and is shown now, as it runs. A step that Yes and No of one condition both lead to directly never runs, and the preview says so. Every trigger is counted when an automation has more than one.
- The changes a run made before it waited count towards its change cap when it goes on.
- **Upgrade note:** an automation with steps further behind a condition may do less than before: it no longer sends a message, opens a ticket or makes a request when the condition does not hold. Look at the preview of such automations after the upgrade; a step that should always run belongs before the condition or on its own line from the trigger.
- Docs: server/docs/architecture/automations.md
