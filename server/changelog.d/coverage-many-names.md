### Fixed: judging a scan of many names takes seconds, not minutes

- After a scan of many targets, the platform read every target again for each finding it had to judge. It now reads each target once for the scan. What is closed and what stays open is the same.
- Docs: server/docs/architecture/finding-closure.md
