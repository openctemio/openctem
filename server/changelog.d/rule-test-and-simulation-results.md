### Fixed: rule tests and attack simulations say what was really checked

- Testing an assignment rule looks at every finding you may see (up to 50,000, or 5 seconds) instead of the newest 100, and says "Matches 36 of 2,536 findings". When it stops early it says "at least". `POST /api/v1/assignment-rules/{id}/test` also answers `examined`, `total` and `complete`.
- When the findings cannot be read, the test ends with an error and Retry. It used to answer that no finding matched.
- Running an attack simulation no longer ends with an error: the result of a run could not be stored.
- A simulation that sends nothing says so before it runs, and its result is "Expected", never "Detected" or "Bypassed". It counts in no detection or prevention rate, and not as covered in ATT&CK coverage. `GET /api/v1/simulations/{id}` says with `sends_traffic` whether a run would send a check.
- Attack simulation shows no detection rate where none was measured.
- API: the `detection` and `prevention` of a simulation run are now one word (`expected`, `not_expected`, `partly_expected`, `not_assessed`, `reachable`, `not_reachable`, `inconclusive`, `not_run`); the sentence is in the run's `output`. Runs can have the new result `expected`.
- Docs: server/docs/architecture/access-control-rules.md
