### Fixed: priorities follow an asset's exposure at once

- After an asset was changed from public to private, its findings kept the priority of a reachable finding for one more run, up to a day. Reachability is now worked out anew on every run from the exposure and the attack paths.
- The impact preview and the approval check of an asset edit count the findings that would drop by the same rule.
- Affected findings correct themselves in the first run after the upgrade. Deadlines are not moved later.
- Docs: server/docs/architecture/priority-explainability.md, server/docs/architecture/asset-risk-governance.md
