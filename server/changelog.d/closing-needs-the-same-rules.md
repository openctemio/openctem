### Changed: a repository scan closes a finding only when it ran the same rules

- When a tool's rules or version changed since a finding was last reported, a scan that no longer reports it leaves it open. It is marked no longer reported and its timeline says why. This applies to CI runs and sensor scans, on every branch.
- The next time the new rules report it and then stop, it closes as before. Dependency and container image findings close as before.
- The same applies when the record of the scan that last reported it is no longer kept. Scanners that never sent their version close findings as before.
- A finding fixed at the same time as the rules changed stays open as "no longer reported" and has to be closed by hand: filter the findings list by Observation "Not seen recently" to find them.
- Docs: server/docs/architecture/branch-only-findings.md, server/docs/architecture/sensors.md
