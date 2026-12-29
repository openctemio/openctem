### Changed: every raise of the data an AI use case sends asks an administrator to confirm

- Raising the most sensitive data a use case sends from public to internal is treated like a raise to restricted: it asks for re-verification when the organization requires it, is a critical entry in the audit log, and owners and administrators are told. This also counts while the use case is off. Lowering it stays one click.
- Docs: server/docs/architecture/ai-use-cases.md
