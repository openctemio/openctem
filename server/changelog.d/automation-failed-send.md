### Fixed: an automation says when its message was not sent

- A message step that sends straight to one channel was recorded as sent also when the channel was not connected, had settings that cannot be used, or refused the message. The step now fails and the run says why, without the address or the answer of the channel.
- When the channel does not want messages of that severity, the step shows as held with that reason instead of sent.
- Nothing is sent twice: a failed step is not repeated by itself.
- **Upgrade note:** an automation whose channel does not work shows failed runs now, and the steps after that message do not run.
- Docs: server/docs/architecture/automations.md
