### Fixed: a finding stays open when a scan cannot say which repository rules ran

- A scan whose rules are read from the scanned repository and cannot be named
  no longer closes findings it does not report; they are marked no longer
  reported, with the reason on the timeline.
- Docs: server/docs/architecture/branch-only-findings.md
