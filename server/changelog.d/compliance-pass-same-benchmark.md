### Fixed: a passed compliance check closes only the failure of its own benchmark

- Two benchmarks can use the same control number. When a scan file showed the control as passed in one benchmark, the open failure of the other benchmark on the same host was closed. A pass now closes a finding only when it is of a benchmark the finding was reported for, no other benchmark still fails on it, and the upload does not report the check as failed too.
- A result whose file names no benchmark closes nothing by passing.
- **Upgrade note:** no migration and no data change. A compliance finding stored without a benchmark name is no longer closed by a passed check. Import a file that names the benchmark, or close the finding by hand. The same goes for a finding whose benchmark carries its version in the name, after the version changes.
- Docs: server/docs/architecture/finding-import.md, server/docs/architecture/compliance-checks.md
