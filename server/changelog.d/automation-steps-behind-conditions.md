### Fixed: an automation runs only the steps its conditions lead to

- In a live run, when a condition leads the other way, every step behind that line is skipped, not only the first, and two conditions one after the other must both hold.
- The preview changes too: preview, simulate and live runs now share one rule. A step that both sides of a condition lead to over steps of their own was missing from the preview and is shown now, as it runs. A step that Yes and No of one condition both lead to directly never runs, and the preview says so. Every trigger is counted when an automation has more than one.
- The changes a run made before it waited count towards its change cap when it goes on.
- **Upgrade note, check before the upgrade:** automations with a condition may act differently, in both directions.
  - Most affected automations do less: a step further behind a condition no longer sends a message, opens a ticket or makes a request when the condition does not hold.
  - One that joins two conditions may now run a step that was wrongly held back. Example: "Critical?" Yes leads to a tag and then to "Public?", whose No leads to a message; "Critical?" No leads to an assignment and then to the same message. For a finding that is public but not critical, "Public?" was asked although "Critical?" said No, and its answer held the message back. Now "Public?" is not asked and the message is sent after the assignment.
  - How to look: open each automation that has a condition, run its preview and compare it with the steps of its latest runs. A step the runs did and the preview leaves out will no longer run. Until the upgrade the preview also leaves out every step where two ways meet, so read those from the drawing. After the upgrade run the preview again: it follows the same rule as the runs, and a step that did not run says why, for example "branch not taken".
  - A step that should always run belongs before the condition or on its own line from the trigger.
- Docs: server/docs/architecture/automations.md
