### Fixed: CI images pick up new OS package fixes instead of reusing stale ones

- The web and console images were rebuilt from a cached `apk upgrade` layer, and an unchanged image was reused for ever, so a new OpenSSL advisory failed the image guard on every merge-queue run. The OS patch stages are now built with no cache (`OS_PATCH_EPOCH` bumped to 2026-12-01 to refresh now), and a reused CI image older than 6 hours is rebuilt.
- Docs: server/docs/development/ci-cd.md
