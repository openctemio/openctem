### Fixed: an unusable notification template and web console errors can be traced

- A notification channel whose message template was saved before the variable set was closed (the earlier presets with `{severity_emoji}`, `{body}`, `{url}`, `{timestamp}`) uses its template again: `{body}` reads as `{description}`, the other three render empty because the channel adds the severity marker, link and time itself. Read time only; stored templates are not changed. Saving still asks for the current variables and the error names the replacement.
- A template that is still unusable keeps the default layout, and the log line `notification template not valid; default layout used` now gives the reason (fixed text plus variable names, never the template text), at warn once per channel and template, then at debug.
- The channel list and the edit dialog say when a channel's template is not used or uses old variables (`message_template_issue` on the channel's `notification_extension`).
- `POST /api/v1/client-errors` also accepts the error class (fixed list), the page's route template (such as `/findings/[id]`, never the address) and the web build version; the API checks their shape and logs them with the kind. The metric keeps the kind as its only label; body limit and rate limits are unchanged.
- Docs: server/docs/architecture/notification-system.md, server/docs/operations/monitoring.md
