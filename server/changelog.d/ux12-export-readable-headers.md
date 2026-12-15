### Changed: the findings CSV export has its columns in words

- Findings: "Export as CSV" saves the file with its header row in words, in the console's language (Title, Priority, Known exploited) instead of the API's column names (`display_title`, `priority_class`, `is_in_kev`). Only the header row changes; every row is the API's own bytes.
- "Export as CSV (raw column names)" in the same menu keeps the API's column names, for scripts that read them. The API response, the JSON export and the vulnerability export are unchanged.
- Docs: web/docs/findings-list.md
