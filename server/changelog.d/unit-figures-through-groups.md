### Fixed: a business unit counts the assets of its asset groups

- Business context, Units: a unit whose assets come through an asset group linked to it showed 0 assets, no findings and risk "None known". Its assets, open findings, critical findings, average risk and "never scanned" now cover the assets added to it and those of its groups, each once. A person who may see only some assets counts only those.
- The Assets list and its facet for a business unit show the same assets as the unit's number. A rule of an asset group that names a unit still matches only the assets added to that unit, so a group linked to a unit cannot keep its own assets in it.
- Docs: server/docs/architecture/criticality-propagation.md
