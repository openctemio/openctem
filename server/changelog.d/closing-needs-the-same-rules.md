### Changed: a repository scan closes a finding only when it ran the same rules

- When a tool's rules or version changed since a finding was last reported, a scan that no longer reports it leaves it open. It is marked no longer reported and its timeline says why. This applies to CI runs and sensor scans, on every branch.
- The next time the new rules report it and then stop, it closes as before. Dependency and container image findings close as before.
- After an update of the scanner or its rules, a finding that was fixed at the same time stays open until a person closes it.
- Docs: architecture/branch-only-findings.md, architecture/sensors.md
