### Fixed: a scan task held back at claim says why

- A task that a sensor's claim held back after the dispatch gate (its targets are limited to ports or paths the sensor does not enforce, its scan window is closed, the program rules or tool settings do not fit the sensor, or the sensor cannot use the proxy pool) used to read only "waiting for a sensor", and a run nobody took failed with a generic "no sensor" message. The hold is now recorded on the task like a gate refusal: the run's task list shows it with its fix, and a run that ends unclaimed names it in its message. New reason codes `scope_held`, `program_held` and `tool_settings_held`.
- Docs: server/docs/architecture/placement.md
