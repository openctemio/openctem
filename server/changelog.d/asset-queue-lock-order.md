### Fixed: asset ports and domain membership batches no longer deadlock each other

- Two batches of the asset-ports or asset-domain-membership worker running at
  once (several API replicas) could rewrite the same address or name in
  opposite orders, and Postgres aborted one of them as a deadlock; the tick
  then ended with an error and the batch was retried later. A batch now locks
  every asset it rewrites in one order before writing, so batches wait for
  each other instead. No migration, no data change.
- Docs: server/docs/architecture/asset-ports.md
