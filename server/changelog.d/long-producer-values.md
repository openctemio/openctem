### Fixed: a finding with a very long address or rule id is no longer lost

- A web finding whose address is longer than 1,000 characters is stored with its complete address. It used to be left out of the import, with an error line in the result.
- An address over 16 KB is stored with its first 16 KB and a hash of the complete one. Two long addresses that differ only at the end stay two findings.
- A rule id, tool name, branch, correlation id or resource name that is too long for its field is stored shortened, with a hash at the end. A link that is too long is left empty. The complete rule id, correlation id, resource name and link are in the source data of the finding, up to 4,096 characters each; a longer one is cut there, with a mark.
- Limits that stay: of an address over 16 KB only the first part and the hash are kept. A title or a rule name is cut at 500 characters, and no complete copy is kept.
- The import result counts findings stored with a shortened value, and those whose complete value was too long to keep.
- **Upgrade note:** two short migrations: one unused index is dropped and one column becomes text. The upgrade changes no rows.
- Docs: server/docs/architecture/deduplication.md, server/docs/architecture/ingest-receipts.md
