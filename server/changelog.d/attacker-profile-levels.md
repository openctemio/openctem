### Fixed: attacker profiles refuse unknown network access and credential levels

- Creating or editing an attacker profile with a network access other than external, internal or physical, or a credential level other than none, user or admin, now answers 400 instead of being stored and silently treated as the weakest level.
- A value an existing profile already holds (for example the old "dmz") can still be saved unchanged; no stored profile is rewritten.
- Docs: server/docs/architecture/scoping-overview.md
