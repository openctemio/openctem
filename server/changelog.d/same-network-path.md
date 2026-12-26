### Changed: a scan closes a finding on an internal address only on the same network path

- When a scan no longer reports a finding on an internal address, the finding closes only if the scan reached that address the same way as the scan that last saw it: directly, or through the same proxy pool. Otherwise it stays open and its timeline says why. Findings on public addresses are not affected.
- An organization that never had a proxy pool sees no change. Where the earlier scan did not record its path, the timeline says that it was taken as direct.
- **Upgrade note:** in an organization that has or had a proxy pool, a finding on an internal address that was last seen before this update is no longer closed by a scan alone. A retest that a person starts, or a person, closes it.
- Docs: server/docs/architecture/finding-closure.md
