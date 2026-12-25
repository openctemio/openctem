### Fixed: "Missing details" and the production approval rule say what really counts

- Inventory health no longer lists an asset as missing details because its environment is empty: nothing in the product sets that field. Hosts, cloud accounts and Kubernetes clusters that only lacked it leave the list at the next refresh, so the figure goes down. Owner, criticality and data classification still count.
- The Standard and Strict scan approval presets name their rule "Active scans on assets tagged production". It always read the tags "production" and "prod" only. A production asset without the tag needs no approval under it, so tag your production assets if you use it. Rules you already saved keep their name and work as before.
- Docs: server/docs/architecture/inventory-health.md, server/docs/rfcs/RFC-073-scan-approval-governance.md
