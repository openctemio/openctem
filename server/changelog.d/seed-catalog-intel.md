### Changed: the synthetic seed fills the vulnerability catalog and intel tables

- `seed -profile catalog` (and the `full` profile, before the schema filler) writes the 33 catalog and intel tables the signed feeds normally fill: CVE records, KEV, EPSS and its history, aliases, affected ranges, version-by-CVE rows, catalog products, taxonomy and definition links, advisory cards with their revisions, public programs, relay rounds and files, and feed bookkeeping.
- Every row uses reserved names (`CVE-2099-*`, `OCA-2099-*`, example.com); the CVE ids the findings already use get records, so the vulnerability pages, exposures and the emerging-threats widget join real rows. Edge values (maximum widths, nulls, unicode, empty text) are included, reruns add nothing, and rows of a real feed are never changed. The coverage report lists the catalog tables with their filled columns.
- Developer tool only: no API, schema or migration change.
- Docs: none (internal developer tool)
