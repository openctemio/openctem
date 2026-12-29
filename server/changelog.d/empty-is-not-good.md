### Fixed: nothing measured no longer reads as good

- An organization without assets or findings no longer sees "0%, On track" or "0.0 / 100" on Data quality, Program health, Executive summary, Reports and the exported summary. The figure says "Not measured", with the reason.
- The Prioritize step of the CTEM loop is not measured until there is a finding. SLA compliance says that no open finding has a deadline instead of "Nothing is past due" with a tick.
- Needs attention, Duplicates, Suggestions and Attack surface review say that there is nothing to check yet, and what to do first, instead of "All clear".
- When AI settings cannot be read, the page says so with a retry on every tab. It no longer says that AI is off, or that 0 tokens were used and no monthly limit is set. Support access offers a retry as well.
- API: these figures are now `null` when there is nothing to measure them on, where they were 0. The fields stay, and a measured 0 stays 0. `GET /dashboard/data-quality`: `asset_ownership_pct`, `finding_evidence_pct`, `median_last_seen_days`, `deduplication_rate`, `median_last_seen_age_hours`, `stale_asset_pct`. `GET /dashboard/executive-summary`: `risk_score_current`, `risk_score_change`, `regression_rate_pct` (an empty cell in the CSV export). `GET /dashboard/process-metrics`: `approval_avg_hours`, `retest_avg_hours`, `stale_assets_pct`, `avg_time_to_assign_hours`.
- API: `GET /assets/attention/summary` also returns `assets`, how many assets the caller can see.
- Docs: server/docs/architecture/dashboard-metrics.md
