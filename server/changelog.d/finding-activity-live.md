### Fixed: a finding's Activity panel shows new entries while it is open

- Activity: "Live" shows only while the server confirmed the subscription. Opening the panel, or a connection that comes back, reads the newest entries, and an open panel also picks up entries written by scans, deadlines and rules: it reads the first page once a minute while the tab is visible. New entries do not move what the person reads.
- Activity: a live event is no longer lost when no API instance listens on the shared bus, a listener that stopped starts again, and a subscription over the limit is refused instead of confirmed.
- Activity: entries that showed an internal code ("closure_proposal_confirmed", "regression_detected_again", "sla restarted") are sentences in English and Vietnamese. An entry of a type the page does not know reads "changed this finding"; an unknown reason is left out.
- Deadlines: the days left are counted in the viewer's calendar, so a deadline early tomorrow is no longer "due today".
- Docs: web/docs/ui/activity-panel.md
