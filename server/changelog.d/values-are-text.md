### Security: values in tickets and notifications are text, masked first

- Ticket mapping templates, notification cards and the texts of an automation's notification step mask secrets in each value before a filter or a length limit applies, and once more in the finished text. Messages to every notification channel are masked the same way as tickets.
- The texts of an automation's notification step are read once, and name values from a fixed list. New: single fields, such as `{{.trigger.finding.title}}`. A name outside the list stays as written, and the check of an automation warns about it.
- **Behaviour change:** `{{.trigger.finding}}` and the other objects list their fields as `title: ..., severity: ...`; `{{.trigger.assets}}` lists the names. A value inside a notification step's link is escaped.
- The text a ticket template builds has a fixed limit before it is cut to the field.
- Docs: server/docs/architecture/automations.md, server/docs/architecture/notification-system.md
