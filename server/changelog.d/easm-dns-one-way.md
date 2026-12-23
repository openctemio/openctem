### Changed: a DNS check that could not be made is not counted as a failure of the asset

- A name server with a private address, or a resolver that failed, no longer raises the asset's failure count.
- Look-alike domains are collected the same way as the DNS checks. One whose answers are incomplete is checked again instead
  of being saved without its mail servers. When only the question for its addresses or its mail servers fails, the last known
  answer stays.
- Docs: server/docs/architecture/easm-dns-checks.md
