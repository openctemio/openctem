### Changed: a proxy pool needs an answer before a sensor uses it

- The API refuses to set a pool for a sensor until somebody said where the pool leads (`409 PROXY_POOL_REACH_UNANSWERED`). Sensors that use a pool already keep it. Scripts that create pools can send `carries` with the pool.
- Adding a proxy at a public address, or one given by name, to a pool that also carries internal targets needs `carries` in the same request (`409 PROXY_POOL_REACH_CONFIRM`).
- People who may change proxy pools get one notice for each pool in use without an answer.
- Docs: server/docs/architecture/sensor-proxies.md
