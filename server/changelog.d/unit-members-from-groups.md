### Changed: an asset group linked to a business unit counts its assets as unit members

- Assets of a group linked to a business unit now take the unit's criticality for finding priority and asset risk, like assets added to the unit one by one. Nothing is copied: leaving the group or unlinking it ends the membership.
- Adding or removing group members, linking or unlinking the group and deleting it re-score the assets at once; links that already exist are picked up by the daily re-scoring.
- Upgrade: additive migration (one view, triggers). No data changes in the migration and the API does not need to stop.
- Docs: server/docs/architecture/criticality-propagation.md, server/docs/architecture/scoping-overview.md
