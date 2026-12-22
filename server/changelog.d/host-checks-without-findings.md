### Fixed: a host with no findings left keeps its Tenable.sc host check

- The host check of a machine is recorded even when its report lists no finding, so the last findings of a fully fixed host can close.
- The raw host check is no longer copied into the asset's attributes.
- Docs: server/docs/architecture/tenable-sc-connector.md
