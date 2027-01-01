### Fixed: re-checks after a fix report follow one set of limits

- A plain reachability re-check now has the same cooldown, per-asset and
  per-organization limits as a template re-check.
- A re-check a limit holds back is no longer lost: it waits and runs by itself,
  for up to 72 hours. The answer says how many started and how many wait.
- `POST /findings/{id}/validate` answers 429 when the finding was checked in
  the last 10 minutes or 3 checks of its asset are running.
- Re-checks refused before this release are not picked up.
- Three migrations: one widens the job kinds, two add small indexes on
  `commands`, built concurrently. No data changes; the API can stay up.
- Docs: server/docs/architecture/durable-jobs.md
