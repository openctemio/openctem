### Changed: the API names the built-in roles Remediator and Remediation lead

- The roles API, dashboard audiences and new audit entries say "Remediator" and "Remediation lead". They said "Fixer" and "Fix lead". Audit entries written before the upgrade keep the old name.
- The ids, the slugs `fixer` and `fix_lead`, the rights and who holds them are the same. A role your organization made keeps its name, also when it is called "Fixer".
- Docs: server/docs/specs/fixer-roles.md
