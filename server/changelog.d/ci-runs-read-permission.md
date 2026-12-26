### Added: See why a pipeline failed without access to the CI settings

- The new permission "View CI Runs Only" (`scans:ci:runs:read`) opens the CI runs of the repositories a person has access to, and why each one failed. It does not open connections, trust rules, pipelines, gate policies or break-glass. Findings in a run still need the permission to view findings.
- The role templates Security analyst and Remediation owner carry it.
- **Upgrade note:** roles made from these templates earlier keep their permissions. To give their members the CI runs, turn on "View CI Runs Only" in the role. Nobody loses or gains access by the upgrade, and API keys and AI connections do not get the permission by themselves.
- Docs: server/docs/architecture/authorization-matrix.md
