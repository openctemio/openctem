### Fixed: figures and lists hold every row

- Compliance: when the assessments do not load, the Controls tab shows an error with a retry. It used to list every control as "Not implemented".
- Compliance: Export waits until the states of the controls are loaded. It used to write every control as "Not implemented" while they were loading or after they failed.
- Compliance: with a framework chosen, both figures on the Controls tab, all controls and implemented ones, are about that framework and counted by the server. The first figure used to count the controls of every framework. The list and its export hold every control. A framework with more than 100 controls was read only up to the hundredth. The frameworks that ship with OpenCTEM have 20 controls at most and were not affected.
- `GET /scan-runs/{id}/tasks` with `per_page=200` returns a `next_cursor` when more tasks follow. The tasks after the first 200 could not be reached with that page size.
- Threat intelligence: the actors list holds every actor. It stopped at 100, and its search and type filter looked only at those.
- Docs: none (the pages and the endpoint now do what they already say)
