### Fixed: the asset ports and domain membership queues no longer stick on one batch

- The `asset-ports` and `asset-domain-membership` controllers claim, rewrite and delete queued assets in one transaction. A batch that ran longer than the 10 s tick was canceled, rolled back and claimed again first on every tick, so one asset with very many dependents (a shared-hosting address with thousands of names) could stop both queues for good.
- Every batch is now bounded below the tick. A batch that stops is cut to a quarter and grows back after batches that finish; an asset that alone exceeds the bound is moved 5 minutes ahead in its queue so the rest drains. Nothing is dropped.
- New metrics `openctem_asset_queue_batch_stops_total{queue}` and `openctem_asset_queue_deferred_total{queue}`. No migration.
- Docs: server/docs/architecture/asset-ports.md ("A batch that cannot finish"), server/docs/architecture/asset-domain-membership.md
