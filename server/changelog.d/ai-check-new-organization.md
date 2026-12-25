### Fixed: a large AI check in a new organization no longer times out

- The page, the results and the export of a check, and the count its worker makes before it asks more, could take very long or end with a timeout while the database had no statistics about the findings of the organization. Each answer now reads its own finding and no other.
- Docs: server/docs/specs/ai-check-findings.md
