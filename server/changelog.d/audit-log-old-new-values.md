### Fixed: the audit log shows what changed

- An event about a changed setting now lists every changed field with its value before and after. The values were recorded and exported, but the console never showed them. Secrets stay hidden: only the change is shown. Passwords, keys, tokens and the secret part of an address are also hidden in events recorded by earlier versions, on the page, in the API and in the export.
- Docs: server/docs/architecture/audit-hash-chain.md
