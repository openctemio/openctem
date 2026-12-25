### Fixed: an asset you set active is no longer marked stale the next day

- With the asset lifecycle turned on, an asset that a person set active again (one asset or a bulk change) was marked stale by the next daily run when no source had reported it. The run now leaves it alone for 30 days, or the days set in Settings, Asset lifecycle, "Keep a reactivated asset active (days)". A longer pause on the asset is kept.
- Assets that were set active before the upgrade are not changed. No migration.
- A collector that no longer lists such an asset marks it with its next complete report after the pause.
- Docs: server/docs/architecture/asset-liveness.md
