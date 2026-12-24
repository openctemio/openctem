### Removed: two database tables nothing used

- The database upgrade removes `taxonomy_entries` (a planned list of weakness names that was never filled) and `vulnerability_report_content_archive` (old text of shared CVE entries, kept only for going back past migration 002967). No page, API or report used them; findings keep their own text.
- **Upgrade note:** migration `drop_unused_tables`. To keep the old CVE text, export it before the upgrade (`COPY vulnerability_report_content_archive TO STDOUT WITH CSV HEADER`) or keep the backup you take before upgrading. Going back one version brings both tables back empty.
- Docs: none (no page, setting or API changes)
