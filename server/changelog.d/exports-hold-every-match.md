### Fixed: the CSV of an asset list holds every asset

- Since v0.21.0: Assets and External attack surface. With more than 10,000 matching assets the CSV ended at 10,000 and nothing said so. It now holds every match, up to 50,000. An asset added, deleted or scanned while the export runs neither repeats nor drops another one.
- An export of assets, exposures or credential leaks that reaches its limit says so before the download and in the file name. When a part of the list cannot be read, no file is saved and the message says how far it came.
- Since v0.16.0: Vulnerabilities. A findings CSV with the most rows one export may hold (10,000) says so instead of "Export downloaded".
- The message after a CSV export ("Exported 120 rows", "No data to export") is in the language of the page.
- API: `GET /assets` with `cursor` takes `sort=-id`, an order that never changes, and `POST /assets/search` takes `page.cursor`.
- Docs: server/docs/architecture/list-query-contract.md
