### Changed: closing findings after a scan is faster beside a default branch nobody named

- A scan that closes many findings of one repository now looks up the repository's default branch once instead of once per finding. This was slow where a `main` branch nobody named was still marked as the default next to the real one.
- Docs: none (same result, less database work)
