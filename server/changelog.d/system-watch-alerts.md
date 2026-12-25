### Fixed: the system watch tells about stopped services and failed backups, and tries again until a message is accepted

- Platform administrators now get a message when a service (Redis, web app, gateway) does not answer for 2 minutes, when every sensor is offline, when a backup run failed although the newest backup is young, and when a check that worked before gives no value any more.
- A message counts as sent only when the mail server or the alert webhook accepted it; otherwise the next check sends it again. A restart no longer repeats messages. No migration: what was sent is kept in the platform setting `system_watch.state`.
- After the server clock ran ahead and was set back, times stored meanwhile no longer keep the watch silent, and a backup time in the future counts as "gives no value".
- **Upgrade note:** a warning that already stands is sent once more after the upgrade.
- Docs: server/docs/operations/monitoring.md (Built-in Health page)
