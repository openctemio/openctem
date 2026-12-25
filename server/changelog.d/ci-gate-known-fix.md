### Fixed: "block only when a fix exists" reads the fixed versions

- With the gate setting **Dependency and image vulnerabilities block only when a fix exists** turned on (it is off by default), the gate now uses the fixed versions the scanner and the CVE catalog name, and the version in the upgrade advice. The gate, the finding page and the update advice share this rule.
- A version that is the installed one or older is not a fix. A version of another release line is one. When no fix is known, the console and the job log say "not known" instead of "no fix".
- **Upgrade note:** where this setting is on, merge requests may start to fail, because more vulnerabilities count as having a fix. To keep pipelines green while the list is worked off, set the gate to warn. Where the setting is off, nothing changes. No migration.
- In the lists, a finding stored before this version keeps the answer it had.
- Docs: server/docs/how-to/connect-ci-pipelines.md, server/docs/specs/ci-gate-reason-lines.md
