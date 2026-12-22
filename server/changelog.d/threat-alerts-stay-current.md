### Fixed: emerging-threat alerts stay current and close with the true reason

- An alert is planned again when a finding of its CVE or of one of its hosts is created or changes status, when one of its hosts is archived, restored or deleted, and at least every six hours for every open alert. Patched hosts, closed findings, KEV removals and lower EPSS now reach the alert's facts, score and host counts; a re-plan sends no message unless something new is urgent.
- An alert with no affected host left closes as `fixed`, `asset_gone`, `out_of_scope` or `no_longer_matches`, by why its hosts left; before, every such close was `fixed`. Only `fixed` counts as a fix: the digest says "N closed (F fixed)", and the alert page shows the reason.
- A closed alert keeps the hosts it held, so it still appears in the list and in a scoped member's digest.
- Migration `20261221084003_threat_alert_reconcile`: one nullable column and three row triggers (findings: insert or status change of a finding with a CVE; assets: status change, delete). No data change; the API does not need to stop. Alerts closed earlier keep their `fixed` reason.
- Docs: server/docs/architecture/emerging-threat-alerts.md ("Keeping alerts current"), server/docs/architecture/database-notes.md
