### Changed: a database test pins the scan credential store's tenant isolation

- Tests only, no behaviour change. A new test runs against a migrated database and proves that another
  organization that knows a scan credential's id or name cannot read, list, count, change, mark used or delete
  it, and that the same credential name stays separate in each organization.
- Docs: none (tests only, no behaviour change)
