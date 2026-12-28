### Added: Settings > Alerts shows whether alerts arrive

- The page lists e-mail and the webhook with their state, the last alert, the last test and, when one is broken, since when and why. "Send test" now exists for e-mail too (it goes to every active administrator), and the page asks whether you saw the message: "not seen" marks the destination as broken.
- While no destination works the console says "Alerts reach nobody": in "Needs attention" on Overview, as one line on the Alerts page, and as a small mark in the header of every other page.
- API: `GET /api/v1/admin/alert-destinations`, `POST /api/v1/admin/alert-destinations/{id}/test` and `/seen`. No migration: results are kept in the platform setting `alerts.destinations`.
- **Upgrade note:** a test message to the webhook now has the type `openctem.alert`, like a real alert, instead of `openctem.alert.test`, and no longer names the administrator who sent it; the admin audit log does. After the upgrade both destinations are "not confirmed" until you send a test and answer. A failed delivery is logged as `alert=alert_not_delivered`; the older `alert=alert_webhook_failed` now only means that the previous address could not be told about a change.
- Docs: server/docs/architecture/platform-console.md (Settings), server/docs/operations/monitoring.md (Built-in Health page), server/docs/specs/alerts-and-incidents.md
