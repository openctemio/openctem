### Added: AI agents' changes carry a label in the database and the audit log

- Every change made through a connected AI application, by an AI agent or with an API key is stored with a label: which agent, and for whom. It is taken from the credential, applies to every code path, and cannot be changed or removed through the product.
- Audit entries carry it in `metadata.via_label`, covered by the audit chain.
- Upgrade: adds one table and one empty column on 12 tables, a few tables at a time. Existing rows do not change, indexes are built without blocking writes, and the API can stay up. Under a running import nothing waited longer than usual. While another transaction holds one of these tables, requests for that table can wait up to 2 seconds per try; a try that gets no lock changes nothing and is repeated. If the upgrade reports a lock timeout, run it again when the table is less busy.
- Docs: server/docs/architecture/via-label.md
