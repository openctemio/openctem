### Changed: provider shared address ranges refreshed

- The built-in list of provider shared front-end ranges (CDN and edge, shared cloud services) is rebuilt from the providers' published lists of 2026-12-19 (dataset version `2026-12-19.1`): small additions and removals, mostly in CDN edge ranges. Scope answers already given keep their dataset version.
- A weekly job now opens an issue when the list on develop is more than 21 days old, before the 30-day age test starts failing every test run.
- Docs: server/docs/architecture/provider-shared-addresses.md
