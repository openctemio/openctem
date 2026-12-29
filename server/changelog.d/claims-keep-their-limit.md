### Fixed: background work takes at most one batch at a time

- A worker that takes the next rows of a queue could take all of them at once, when PostgreSQL had last renewed the statistics of the table while the queue was empty. No row was lost or taken twice, but one worker held work meant for several, and leases could run out before it reached the last rows. Each claim now finds its rows once and keeps its limit: jobs with retries, asset queues, software matching, threat alerts, pipeline results, screenshots to remove, assets and organizations due for deletion, and the notices about requests and proxy pools.
- Docs: none (no change in use)
