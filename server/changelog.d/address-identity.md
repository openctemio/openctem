### Fixed: hosts are no longer joined by an address every machine has

- Two hosts reported under different names within 7 days became one asset when both listed the same loopback, link-local or carrier NAT (`100.64.0.0/10`) address, and the asset changed its name with each report. These addresses, and unspecified, multicast and broadcast ones, no longer make two hosts or network devices one asset. They are still stored and shown.
- Adding such an address by hand is no longer refused because a host records it.
- Assets joined before stay as they are. Hosts that were joined only by such an address appear as separate assets with their next report, and count toward the asset limit. No migration.
- Docs: server/docs/architecture/asset-identity-resolution.md, server/docs/specs/asset-address-identity.md
