### Fixed: one extreme row no longer stops the remediation suggestion run

- The version of a remediation suggestion is now bigint (migration `20261210220627_remediation_suggestions_version_bigint`). A suggestion whose version sat at the integer maximum made every run of its organization fail with "integer out of range", so suggestions were neither refreshed nor expired. The migration keeps every value and rewrites a small table; the API keeps running during the upgrade.
- The monthly AI token totals add prompt and completion tokens in bigint, so one row with extreme counts cannot make the budget read fail.
- Docs: none (bug fix, no behaviour change to document)
