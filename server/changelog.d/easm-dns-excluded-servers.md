### Changed: the lame delegation check follows the organization's exclusions

- The check for lame delegations asks a name server directly only when the name, the name server and its address are not
  excluded. Otherwise the asset's Coverage says "Not checked, excluded from scope" and an open exposure stays open.
  Lookups through the platform's resolver are unchanged.
- Name servers are asked directly only while the exclusions can be read.
- When one name server of a delegation is excluded, the whole delegation is not judged.
- Docs: server/docs/architecture/easm-dns-checks.md
