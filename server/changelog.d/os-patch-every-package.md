### Fixed: images upgrade every OS package, not only OpenSSL

- The web, console, all-in-one, gateway, migrations and seed images upgraded only `libssl3` and `libcrypto3` (and `zlib`) over their pinned Alpine base, so a fixed advisory in another package (busybox, CVE-2026-140044) stayed in the image and the image guard stopped the merge queue. Every patch stage now runs `apk upgrade` over every package, and a check refuses a Dockerfile that upgrades a named list.
- Docs: server/docs/development/ci-cd.md
