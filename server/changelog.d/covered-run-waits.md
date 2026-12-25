### Changed: automatic closing compares the timeout and the retries of both scans

- A scan with a shorter timeout or fewer retries than the scan that last saw a finding no longer closes it. The same or higher values do.
- Docs: server/docs/architecture/finding-closure.md
