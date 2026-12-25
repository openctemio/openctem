### Fixed: "discovery off" on a scope entry also stops the subdomain checks

- With discovery switched off on a scope entry, the certificate watch stopped but the automatic checks went on looking for subdomains of its name, passively every day and by DNS guessing every week. They are no longer planned. The other checks of the name go on. When another active entry with discovery on covers the same name, discovery runs.
- An entry with an end date follows its own switch: on for one added since the switch exists, off for one that had an end date when an earlier upgrade introduced it. `PUT /api/v1/scope/targets/{id}` with `"discovery": true` turns it on.
- No setting to change and no migration; the next planning pass applies it.
- Docs: server/docs/architecture/asset-coverage.md
