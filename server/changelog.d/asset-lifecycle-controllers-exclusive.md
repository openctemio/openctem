### Fixed: the asset lifecycle and liveness passes run on one replica at a time

- With several API replicas, the daily asset lifecycle pass and the 15-minute liveness pass each ran on every replica at once: a stale asset got two "disappeared" history rows, the liveness summary audit row and the administrator notice were written twice, and two replicas reading the same daily "gone" budget could together mark more assets gone than it allows. Both now hold the controller lease, so one replica runs each tick.
- Docs: server/docs/architecture/asset-liveness.md
