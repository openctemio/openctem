### Fixed: refused targets no longer return to every coverage batch

- While a capability's previous coverage run was still active, the targets the scope gate refused
  were not recorded, so the next pass offered them again and they could keep taking the places of
  other assets. They are now marked `blocked` with the gate's code and rechecked after 6 hours, as
  when a run starts. The gate's decisions are unchanged.
- Docs: server/docs/architecture/asset-coverage.md
