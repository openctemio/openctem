### Fixed: a count that stops at 10,000 says "10,000+"

- External attack surface (its tiles and its list), "Assets I own" on My work, the assets of a business unit, "Add assets" of an asset group, "Add all matching to group" and the asset picker of a scan showed exactly 10,000 when more assets matched. They now show "10,000+".
- New scan, asset picker: with more than 1,000 matching assets the button said "Select all" although a scan takes at most 1,000. It now says "Select the first 1,000 matching".
- Docs: server/docs/architecture/list-query-contract.md
