### Fixed: a webhook sent by an automation says what it is about

- The webhook of an automation step said `event_type` `test` and had a new `webhook-id` every time, so a receiver could not tell it from a test. It now says `workflow_notification`, has the same `webhook-id` and `idempotency_key` for the same step of the same run, and carries `finding_id` when the run is about one finding. A Splunk channel gets the same event type.
- **Upgrade note:** a receiver that waits for `test` from an automation must wait for `workflow_notification`. No other field changed, and `event_version` stays 1.
- Docs: server/docs/architecture/notification-system.md
