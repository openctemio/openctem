### Fixed: flaky test of the vulnerability feed test-fetch audit
- The test looked for a leaked "502" in the whole marshalled audit entry, whose generated ids and timestamp sometimes contain those digits (about 2 failures in 100 runs). It now checks only what the service recorded. No product change.
- Docs: none (tests only)
