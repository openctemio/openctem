### Changed: a new asset's first automatic check starts within minutes

- Automatic coverage holds a small batch back until it fills a task of the tool, up to 6 hours. A new asset's first check no longer waits for that: it starts on the next pass (about a minute) and takes the checks already due with it. Later rounds wait for a fuller batch as before.
- A check whose run cannot be started because of an error on the platform now waits an hour, then longer after each failure, instead of trying again every minute. The asset's page says so.
- The daily budget, the batch size and one active run per capability are unchanged, so many new assets share runs.
- Docs: server/docs/architecture/asset-coverage.md
