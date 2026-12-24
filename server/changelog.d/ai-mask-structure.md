### Changed: masking for AI keeps what a check is about

- In lines of code, names such as `req.query.name` are no longer taken for hosts. A name that belongs to the organization (its assets, their domains, its members) is still masked, also reversed as in package names, and so is everything in strings, comments, configuration files and other text.
- A cookie keeps its name and its flags; its value stays hidden. A package version such as `2.2.8.1` is no address, and `SSH-2.0` is no ticket number.
- One rule masks the whole value of a secret, also when a link stands beside it or in it.
- This counts for AI triage, AI agents and the second question. No migration.
- Docs: server/docs/architecture/ai-context-masking.md
