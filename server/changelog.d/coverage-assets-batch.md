### Fixed: closing after a scan loads the assets together

- After a scan of many targets, the platform read each asset with a query of its own to decide what the scan covered. It now reads them together. When they cannot be read, the scan closes nothing.
- Docs: server/docs/architecture/finding-closure.md
