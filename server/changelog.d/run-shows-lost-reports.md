### Fixed: a run shows results that could not be saved

- A step whose report the platform accepted and could not save now says so on the run: "1 report could not be saved, so results are missing." Before, the step looked like one that found nothing. The step keeps its state, and the message goes away when the report is sent again.
- A report whose job crashed, or whose worker was gone on the last attempt, is now marked failed, and a step waiting for it goes on.
- API: `reports_not_saved` on the steps of a run and of its map.
- Migration `20261224220500_step_reports_not_saved`: one column on scan_run_steps with a constant default, no table rewrite.
- Docs: server/docs/specs/lost-report-on-its-run.md, server/docs/architecture/sensor-result-binding.md
