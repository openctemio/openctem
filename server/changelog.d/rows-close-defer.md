### Fixed: query results are always closed, also on an early return

- The asset lifecycle worker, the SLA escalation controller, the ingest job claim and the campaign member role checks now close their query results with a deferred close right after the query, so a failure or panic part way through a read can no longer hold a database connection. The explicit early close stays where the same transaction runs further statements.
- A unit test reads the whole server tree and fails on a query result that is closed without a deferred close.
- Docs: none (internal correctness fix, no behaviour or API change)
