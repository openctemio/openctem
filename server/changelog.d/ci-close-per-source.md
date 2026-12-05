### Fixed: a CI run closes only findings of what it scanned, not every finding of the same tool

- A trusted CI run on the default or a protected branch closed every finding of a tool it ran that it did not report. Trivy answers several capabilities (dependencies, infrastructure code, images) under the one name, so a pipeline run that ran only the infrastructure-code job (another job skipped, or dependencies scanned in a scheduled pipeline) closed the dependency findings the last full run had reported; the next dependency scan reopened them.
- The run now records, per tool, the finding sources its reports covered (`sca`, `iac`, `sast`, ...), and closes and marks fixed only findings of those sources. A run recorded before this release closes nothing.
- Docs: server/docs/architecture/branch-only-findings.md (CI runs that close findings)
