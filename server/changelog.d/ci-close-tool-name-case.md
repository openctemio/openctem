### Fixed: a CI run closes the findings of a tool whose report names it with capitals or spaces

- A CI run stores the tools it ran sanitized ("Semgrep OSS" becomes `semgreposs`), while findings keep the tool name the report wrote. The close of findings a trusted run no longer reports compared the two exactly, so a run whose tool name had capitals, spaces or other characters never closed or marked fixed anything.
- The comparison now puts both names in the run's form. Tenant, repository, branch and finding-source scoping are unchanged; no migration.
- Docs: server/docs/architecture/branch-only-findings.md (CI runs that close findings)
