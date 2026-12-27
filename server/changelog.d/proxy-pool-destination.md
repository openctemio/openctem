### Changed: a proxy pool says where it leads

- A proxy pool now stores whether it goes out to the internet or leads into your network (`carries`: `public` or `all` in `/api/v1/proxy-pools`), who said so and when. A pool named for a sensor carries internal targets only when it is `all`. A new pool carries public targets only until somebody says otherwise.
- Pools that are already named for a sensor keep carrying every target after the update and show as not confirmed.
- The platform records the network path of each scan job: direct, or through which pool.
- Upgrade: two migrations, no stop needed. Going back to the earlier version makes every pool named for a sensor carry all targets again.
- Docs: server/docs/architecture/sensor-proxies.md
