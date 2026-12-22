### Behaviour change: dashboards and the attack surface no longer count out-of-scope assets

- Asset figures leave out assets that are out of scope, as the inventory does: totals, crown jewels, coverage, ownership, new assets and certificates on dashboards and the executive summary, program and cycle metrics, the attack surface overview, its score and attack paths. The totals of these pages and of the inventory agree.
- A cycle's count of priority changes leaves out findings on out-of-scope assets, as its other finding figures do.
- Attack paths: an asset excluded from scanning stays on a path as a marked step ("Not scanned by your rule", `not_scanned` in the API), because it still exists. A path can start there; such a way in is counted apart from the entry points (`entry_points_not_scanned`). It is no target or choke point, and its findings do not count. A path through an asset that is not yours, retired or archived ends there.
- **Upgrade note:** daily figures already stored are kept as they were. The rule applies from the day of the upgrade, so a trend line may step on that day. The attack surface score changes with its next calculation.
- Docs: server/docs/architecture/out-of-scope.md, server/docs/architecture/attack-paths.md
