### Changed: AI permissions have plain names and one group on the role pages

- Every AI permission has a name and a description in English and Vietnamese that say what it opens. "AI triage" is called "AI check" in the console, including the settings section, the audit log and automation. Keys, API paths, the module id and audit event names are unchanged.
- The role pages show one "AI" group in three parts (using AI, knowledge for AI, managing AI) with a line about the list of who can use AI. Search finds a permission by its English name, Vietnamese name or key.
- "All read" and "All write" no longer tick the permissions for managing AI or other powerful ones (inviting people, roles, API keys, the secret store, integrations, organization settings).
- With the AI module off, a role's AI permissions stay visible and removable.
- Docs: [How to give a team access](../docs/how-to/give-a-team-access.md)
