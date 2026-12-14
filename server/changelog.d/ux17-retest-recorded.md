### Fixed: a recorded pentest retest shows on its row at once

- Campaign Retests tab and the Retest queue: after a retest was recorded, the finding's row still read as never retested ("Previous retests" empty), and under History "Retest results" read 0/0 with no last retest, because the finding lists carried no retest data. The lists now carry each finding's retest figures, so the row counts the new retest as soon as it is recorded.
- A finding whose latest retest passed but which is still fix applied (a tester recorded it) says that it waits for a lead or reviewer.
- API: findings in `GET /api/v1/pentest/findings` and `GET /api/v1/pentest/campaigns/{id}/findings` have an optional `retest_summary` (`passed`, `failed`, `partial`, `inconclusive`, `last_result`, `last_at`). It is present only for a caller who holds `pentest:retests:read` and only on a finding that has a retest with a result. No migration.
- Docs: server/docs/architecture/pentest-remediation.md
