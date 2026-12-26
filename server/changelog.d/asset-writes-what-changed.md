### Fixed: saving an asset no longer undoes what a scan stored in the meantime

- Editing, activating or synchronizing an asset wrote back every value it had read. A last seen time, risk score, exposure or property stored in between was lost. Now only what was changed is written, property by property.
- Docs: server/docs/specs/asset-two-editors.md
