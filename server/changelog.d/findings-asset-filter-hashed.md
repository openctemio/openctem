### Fixed: finding filters and search on asset type, domain or name stay fast at volume

- Filtering findings by asset type, asset domain or asset name, and searching for a word that matches many findings, no longer compares every finding with every matching asset. On 500k findings and 30k matching assets: "asset type is not subdomain" 10.2 s to 0.4 s, "asset type is subdomain" 1.1 s to 0.8 s, a search for a word in most titles about twice as fast (the remaining time is reading the matching findings), while a rare word keeps its index plan (10 ms).
- Docs: none (same filters and results; only the query plan changes)
