### Fixed: the seed catalog test no longer fails at random in CI

- The test that checks the seed's catalog writer fills every catalog table and adds nothing on a rerun now runs on its own private database. The catalog tables are shared by every tenant, and other packages' tests write them at the same time, so whole-table counts on the shared test database sometimes changed between the run and the rerun. The seed itself was already idempotent; only the test was wrong. The test also no longer deletes catalog rows that other tests use.
- Docs: none (test-only change; no documented behaviour changes)
