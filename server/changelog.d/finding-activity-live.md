### Fixed: a finding's Activity panel shows new entries, and the AI's answer is on the Overview tab

- Activity: "Live" shows only while the server confirmed the subscription. Opening the panel, or a connection that comes back, reads the newest entries, and an open panel also picks up entries written by scans, deadlines and rules: it reads the first page once a minute while the tab is visible. New entries do not move what the person reads.
- Activity: a live event is no longer lost when no API instance listens on the shared bus, a listener that stopped starts again, and a subscription over the limit is refused instead of confirmed.
- Activity: entries that showed an internal code ("closure_proposal_confirmed", "regression_detected_again", "sla restarted") are sentences in English and Vietnamese. A code without a sentence is not shown.
- AI answer: it stands on the Overview tab under "Why it matters", as one line that opens the reasons in place, and says when the AI is still working. When the AI suggests another severity than the finding has, the page says so and offers to keep the severity or to change it the normal way. The Severity line and the newest AI entry in Activity lead to it.
- Deadlines: the days left are counted in the viewer's calendar, so a deadline early tomorrow is no longer "due today".
- Docs: web/docs/ui/activity-panel.md
