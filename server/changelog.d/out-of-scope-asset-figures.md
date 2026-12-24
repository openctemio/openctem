### Behaviour change: dashboards and the attack surface no longer count out-of-scope assets

- Asset figures leave out assets that are not yours, retired or archived, as the inventory does: totals, crown jewels, coverage, ownership, new assets and certificates on dashboards and the executive summary, program and cycle metrics, the attack surface overview, its score and attack paths. The asset totals of these pages and of the inventory agree. Exposures are not part of this change.
- A cycle's count of priority changes leaves out findings on out-of-scope assets, as its other finding figures do.
- Attack paths: a path ends at an asset that is not yours, retired or archived. One that only must not be scanned is a step, a target or an entry point like any other. An asset that could be reached only through a hidden one no longer counts as reachable, so the priority of its findings can go down when they are next rated.
- **Upgrade note:** daily figures already stored are kept as they were. The rule applies from the day of the upgrade, so a trend line may step on that day. The attack surface score changes with its next calculation.
- Docs: server/docs/architecture/out-of-scope.md, server/docs/architecture/attack-paths.md
