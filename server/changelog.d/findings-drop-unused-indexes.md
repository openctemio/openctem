### Changed: findings carry 36 fewer indexes, so writes and query planning are cheaper

- 36 indexes on findings are dropped: 31 that no query reads (no filter, join or sort in the code uses their columns; production statistics over about eight weeks show no scan for 26 of them and at most 5 one-off scans for the rest) and 5 whose columns another index already serves (`idx_findings_asset_id_notnull`, `idx_findings_component_id`, `idx_findings_dashboard`, `idx_findings_open_severity`, `idx_findings_priority_class`). Findings go from 102 indexes to 66.
- On the 500k-finding dataset: an SLA escalation batch of 1 000 findings takes 635 ms instead of 932 ms (2 912 dirtied buffers instead of 6 420), an ingest re-sighting of 1 000 findings 704 ms instead of 930 ms, and planning a findings list or count query takes 4-6 ms instead of 8-12 ms. No list, filter, search or dashboard query got slower.
- Unique, foreign-key and worker indexes are kept, and so are the indexes behind list filters and sorts that production has not used yet (CVSS, EPSS, port, family, compliance result, reachable, file path, severity sort).
- Upgrade: each index is dropped concurrently in its own migration (no lock that blocks reads or writes of findings); no data changes; the API keeps running. The down migrations build them again.
- Docs: none (internal indexes; no behaviour, setting or API change)
