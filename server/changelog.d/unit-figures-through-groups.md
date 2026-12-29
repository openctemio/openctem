### Fixed: a business unit counts the assets of its asset groups

- Business context, Units: a unit whose assets come through an asset group linked to it showed 0 assets, no findings and risk "None known". Its assets, open findings, critical findings, average risk and "never scanned" now cover the assets added to it and those of its groups, each once. A person who may see only some assets counts only those.
- The Assets list and its facet for a business unit show the same assets as the unit's number. A rule of an asset group that names a unit still matches only the assets added to that unit, so a group linked to a unit cannot keep its own assets in it.
- The open and critical findings of a unit are the numbers the dashboards count, so they stay quick with millions of findings. When they are not counted yet or cannot be read, the units still appear and the page says "Not counted yet" instead of 0.
- Pickers and filters that only need the names of the units no longer wait for their figures. API: `GET /business-units?figures=none`; `finding_count` and `critical_finding_count` can be null.
- Docs: server/docs/architecture/criticality-propagation.md, server/docs/specs/business-unit-figures.md
