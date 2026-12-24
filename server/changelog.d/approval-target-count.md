### Fixed: approval rules count every asset of a scan

- Scans of asset groups and wildcards now count all their assets toward approval rules, each asset once; such scans may ask for approval that did not before.
- Approval rules on tags, criticality and crown jewels also read the asset a target is on, whatever the spelling of the target, and the addresses inside a range.
- Docs: server/docs/architecture/scan-approval.md
