### Fixed: a passed compliance check closes only the failure of its own benchmark

- Two benchmarks can use the same control number. When a scan file showed the control as passed in one benchmark, the open failure of the other benchmark on the same host was closed. A pass now closes a failure only when both name the same benchmark, and only when the upload does not report the check as failed too.
- A result whose file names no benchmark closes nothing by passing. Close such a finding by hand, or import a file that names the benchmark.
- Docs: server/docs/architecture/finding-import.md, server/docs/architecture/compliance-checks.md
