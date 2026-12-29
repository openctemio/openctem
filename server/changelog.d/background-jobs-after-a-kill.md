### Fixed: background jobs start again within minutes after a server was killed

- When a server was killed while a background job ran, the job stayed blocked for up to 24 hours, also after a restart: the daily priority check and the threat feed refresh for up to a day, the risk history for 6 hours, the KEV refresh for an hour. Now it starts again within 6 minutes of the restart (up to 11 minutes at the first start after the upgrade from v0.37.0 or earlier), and the log says once per job that it waits and for which server.
- Upgrade: blocks left by v0.37.0 or earlier are taken over at the first start, the last of them within 11 minutes. Stop all old servers before you start the new version; beside an old one, a job can run twice at the same time.
- With several servers started together, each runs these jobs once at its start, one after another. After that a job runs once per interval.
- A server that cannot reach the database for about 5 minutes ends the background jobs it is running, because another server may take them over.
- Going back to v0.37.0 needs no change to the data. If the newer server was killed, wait 5 minutes before you start v0.37.0.
- Docs: server/docs/operations/monitoring.md (a background job waits after a restart), server/docs/architecture/scan-lifecycle.md (controller leases), server/docs/rfcs/RFC-046-scans-redesign.md (section 11)
