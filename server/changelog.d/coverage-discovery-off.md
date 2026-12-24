### Fixed: "discovery off" on a scope entry also stops the subdomain checks

- With discovery switched off on a scope entry, the certificate watch stopped but the automatic checks went on looking for subdomains of its name, passively every day and by DNS guessing every week. They are no longer planned. The other checks of the name go on. When another active entry with discovery on covers the same name, discovery runs.
- No setting to change and no migration; the next planning pass applies it.
- Docs: server/docs/architecture/asset-coverage.md
