### Fixed: the findings asset filter e2e test runs again

- `04-findings-asset-filter` picked its asset by the asset list's `finding_count`, which the asynchronous risk rescore fills after the CI seed, so the test skipped itself on every run and the assetId filter went untested. It now picks assets from the findings list and fails instead of skipping when none is found.
- Docs: none (test change, no product behaviour change)
