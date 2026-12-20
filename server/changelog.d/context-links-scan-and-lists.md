### Changed: work keeps its context between pages

- Scan on an asset, an emerging threat or the attack surface sends the asset ids (the server names each asset and checks scope), and its folded options choose where the scan runs (sensors, scan zone) and its profile. "View run" opens the run that started.
- An asset group has a Scan action (page and row menu) that opens New scan with the group filled in; "Run a scan" links open New scan. New scan accepts `?new=scan&assets=<ids>` or `&group=<id>`: only a prefill, checked by the server on create.
- A page opened from another object shows "From: <name>" with a link back (`?from=<kind>:<id>`); it never changes results.
- Scan runs filter by sensor (`/scans/runs?sensor_id=<id>`, from a sensor's scan count); `/sensors?sensor=<id>` opens that sensor; sensor fix links keep the sensor and open the Add zone form (`?new=zone`).
- Remediation tasks read `finding_id`, `campaign_id`, `search` and `sort` from the address and show the finding or campaign as a removable chip.
- Docs: web/docs/ui/shared-kit.md
