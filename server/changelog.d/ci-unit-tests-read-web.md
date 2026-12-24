### Changed: API CI runs the unit tests when a web file they read changes

- A pull request that changed only web files skipped every Go job, so a Go test that reads the web console (page routes, permission constants, catalogs, fixtures) first failed in the merge queue. `Unit tests that read web files` now runs `./tests/unit` when a file under `web/src/` or `web/console/src/` changes. `.github/api-reads-web.txt` lists the prefixes and a test keeps the list true.
- Docs: server/docs/development/ci-cd.md
