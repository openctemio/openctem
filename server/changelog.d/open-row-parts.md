### Added: work and informational counts on assets, groups and business units

- Assets, asset statistics, asset groups and business units report `work_count` (open findings to work on) and `informational_count`, by the same definition as the open findings figures. Compliance results and held findings are in neither. `finding_count` and `findings_total` keep their meaning.
- The asset filters `has_findings` and `finding_count` no longer count held findings, so they match the number on the row.
- Migration: the index behind the counts per asset is replaced by one that also holds `priority_class` and `practice` (`idx_findings_asset_open_parts`). It is built and the old one dropped CONCURRENTLY; findings stays readable and writable.
- Docs: server/docs/architecture/dashboard-metrics.md
