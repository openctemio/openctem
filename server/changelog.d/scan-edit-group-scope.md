### Changed: who may change a scan of asset groups

- A person with a limited data scope can edit or activate their own scans, and somebody else's when they can see every asset of its groups and no group is empty or has archived assets. Otherwise the answer is 403 `SCAN_GROUPS_OUT_OF_SCOPE`, and they can clone the scan instead.
- Administrators and people with full data access are not affected. An API key counts as the person it belongs to.
- Docs: server/docs/architecture/scan-ownership.md
