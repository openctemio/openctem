### Fixed: "Ready to close" stays fast after a large import

- The list, its count and the number in the menu could take seconds when many closings were proposed soon after a large import, before the database had refreshed its table statistics. Each proposal now looks up its own finding.
- Docs: server/docs/architecture/finding-verification-plan.md (Ready to close)
