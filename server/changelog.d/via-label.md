### Added: AI agents' changes carry a label in the database and the audit log

- Every change made through a connected AI application, by an AI agent or with an API key is stored with a label: which agent, and for whom. It is taken from the credential, applies to every code path, and cannot be changed or removed through the product.
- Audit entries carry it in `metadata.via`, covered by the audit chain.
- Upgrade: adds one table and one empty column on 12 tables. Existing rows do not change. Their indexes are built without blocking writes.
- Docs: server/docs/architecture/via-label.md
