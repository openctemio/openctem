### Added: per-type inventory health rules

- `configs/asset-types.yaml` declares, per asset type, the details an asset should carry
  (`recommended_fields`: owner, criticality, environment, data classification) and the links
  it should have (`expected_links`, checked against the relationship registry). They are
  generated into the Go registry and feed the inventory health figures. No migration, no
  change to the served registry document.
- Docs: server/docs/architecture/inventory-health.md
