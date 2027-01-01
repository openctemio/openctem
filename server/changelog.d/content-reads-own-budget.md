### Fixed: a large content update is no longer refused half way

- A sensor that updates a content pack asks for each changed file. Those requests shared a budget of 5 per second with the polls for jobs, so an update of more than about 20 files was refused with `429` half way, and the sensor's polls with it. Content reads now have a budget of their own: 50 files per second for a sensor (300 at once) and 500 per second for an organization. Whole packs stay at 5 per second for a sensor.
- The server hashes the files of a pack once instead of on every file request.
- Docs: server/docs/architecture/content-packs.md
