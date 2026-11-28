### Fixed: material-change check uses the shared internet-facing definition
- The standing-decision material-change job now decides "internet exposed" with the same rule as the asset list, dashboard and approval policy (public exposure or reachable from the internet), so an accepted risk on a publicly exposed asset is re-checked like any other.
- Docs: none (internal consistency fix; no setting or screen changes)
