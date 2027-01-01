### Added: a CI run says why it closed no finding

- The run detail and the repository's CI/CD card show why a judged run closed
  no finding and what to do next, in English and Vietnamese. The run API
  returns it as close_refusal, a fixed code, to whoever may read the run.
- Migration 20261231130000 adds the nullable column ci_runs.close_refusal.
  Runs judged before the upgrade show no reason.
- Docs: server/docs/architecture/branch-only-findings.md
