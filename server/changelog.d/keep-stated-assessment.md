### Fixed: a scan no longer replaces an impact assessment that someone stated

- Trivy reports a status of its own for each vulnerability, such as "fixed" when a version with the fix exists. A scan used to write it over the impact assessment of the finding, so an assessment from a person, the organization or an imported document could be lost. That assessment now stays as it was, with its reason, text, source and time. The status from the scan is used only where a finding has no stated assessment.
- A newer statement from a person or a document still replaces an older one. An assessment that a scan already replaced does not come back by itself: import the document again. No migration.
- Docs: server/docs/architecture/finding-source-interop.md (VEX).
