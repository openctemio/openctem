### Fixed: priorities are recalculated without a pause when one organization has many assets waiting

- On an install with one organization, the background work took at most 50 waiting assets every 10 seconds, also when they were done after a second. It now goes on with the next ones for as long as a run may start assets (7.5 of every 10 seconds). With several organizations each still gets its turn.
- Docs: server/docs/architecture/scoring-versions.md
