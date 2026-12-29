### Fixed: ranking after an upgrade finishes on assets with very many findings

- After an upgrade with a new priority model, an asset with more than about 12,000 open findings was never ranked: each run was cut off after a minute and started from the beginning. Ranking now keeps what it has done and goes on in the next run, whatever the size of the asset. While a new priority model ranks such an asset, other organizations wait no longer than before.
- A change on such an asset while it is being ranked (known exploited list, owner, exposure, settings) reaches all its findings.
- An ordinary recalculation of one asset may now take up to ten minutes instead of one. During it, other recalculations on that server wait. An asset that needs more than ten minutes starts again from the beginning.
- In organizations with millions of findings the lookup of attack paths ran into its limit of 30 seconds, every run of the ranking waited for it again, and findings were ranked without attack paths. The limit is now 55 seconds. If that is not enough either, the lookup is not repeated for five minutes; meanwhile the last known attack paths are used, or none if there are none yet.
- Two servers no longer recalculate the same asset at the same time.
- **Upgrade note:** no migration and nothing to do. Ranking that did not finish continues by itself after the upgrade.
- Docs: server/docs/architecture/scoring-versions.md
