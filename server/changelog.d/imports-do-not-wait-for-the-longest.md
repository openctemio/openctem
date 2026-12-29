### Fixed: one long import no longer makes every other import wait

- While one import ran for a long time, the other ingest workers of the same server had stopped, so reports of every organization queued behind it. A worker that finds the queue empty now asks again every two seconds as long as another one is busy.
- Unchanged: the number of workers, the order in which imports are taken and the per-organization limit. After five minutes, or 50 imports, of one round no new import is taken until the running ones end.
- Docs: none (fix of import speed, no setting or interface changes)
