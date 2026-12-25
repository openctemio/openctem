### Changed: automatic closing compares the settings and targets of both scans

- A scan closes a finding it no longer reports when it ran with the same settings (checks, severities, tags, own templates, excluded paths, intensity, depth) at the same address and port as the scan that last saw it. Pace settings may differ.
- Otherwise the finding stays open and its timeline says why, at most once in 30 days for each reason. A retest, or a scan with the earlier settings, settles it.
- Docs: server/docs/architecture/finding-closure.md
