### Fixed: the asset list says "In scope" only when a scope entry covers the asset

- The inventory's scope chip was driven by "a scan may reach it", which is also true for an asset no
  scope entry covers when the organization's setting for assets outside scope lets scans check it.
  Such an asset read "In scope" in the list and "Out of scope" on its page.
- `GET /assets?with_triage=true` rows now carry `triage.scope_status` (`in_scope`, `not_covered`,
  `excluded`, `internal`), computed for the page with the same scope rule the asset page and the
  scan dispatcher use. `scan_allowed` is unchanged and still equals the dispatcher's decision.
- The chip reads "In scope" only for `in_scope`; "Not in scope" (with a tooltip saying whether scans
  still reach it), "Excluded" and "Internal" otherwise. English and Vietnamese.
- Docs: server/docs/architecture/easm.md
