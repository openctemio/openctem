### Added: sensor fleet and compliance benchmark dashboard widgets

- New dashboard metric `sensors.state`: the organization's sensors by operational state (online, needs attention, late, stale, offline, idle, never connected, disabled, revoked), counted as the Sensors page counts them; each state opens the sensors list filtered to it. Needs `sensors:read`; hidden while the sensors module is off.
- New dashboard metric `compliance.benchmarks`: the pass rate of each compliance benchmark over the assets the reader can see, failing first, read with the compliance view's own statement. Needs `findings:read`.
- Empty widgets now offer the step that fills them: emerging threats, attack surface posture and compliance benchmarks offer Set up a scan, the sensor fleet offers Add a sensor and campaign progress offers Start a campaign, instead of Import results for all of them.
- Docs: server/docs/architecture/dashboards.md ("Sensor fleet and compliance benchmarks")
