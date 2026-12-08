### Changed: a CI scanner whose tool is not installed says so

- The console now explains the CI runner reason `tool_missing` (the capability's tool is not installed on the runner) and points to the capability's image in the Pipeline snippet, instead of "the runner did not say why". The `scan_failed` text no longer claims a missing tool. No server change: reasons are stored as the runner sent them.
- Docs: server/docs/how-to/connect-ci-pipelines.md#a-degraded-pipeline
