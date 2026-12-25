### Fixed: a dashboard figure that could not be read shows an error, not zero

- When one of the reads behind the dashboard statistics failed, the server answered with zero counts, which read as "no risk". `GET /api/v1/dashboard/stats` now names the parts it could not read in `unavailable` (assets, findings, repositories, recent_activity, finding_trend), and the page shows "Couldn't load these figures" with Retry in the card of that part. The other cards keep their figures.
- Docs: none (the figures explain themselves on the page)
