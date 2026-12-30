### Fixed: a CSV of assets sorted by name follows the list

- Since v0.38.1: Assets and External attack surface. In a CSV sorted by name, names with capital letters, accents or punctuation could stand at another place than in the list. The API now says how the database sorts text (`text_order` on the first page read by id), and the file follows it.
- Docs: server/docs/specs/complete-exports.md, server/docs/architecture/list-query-contract.md
