### Fixed: an old finding no longer stops an import from closing fixed findings

- When a host had an open finding that no scan had reported for more than 90 days, or one stored without a type, importing a new scan of that host closed nothing: findings that were fixed stayed open. The import now closes them. The old finding stays open, and the receipt counts it as kept.
- **Upgrade note:** no migration and no data change. To close what an earlier import left open, import a new scan of the host.
- Docs: server/docs/architecture/finding-import.md
