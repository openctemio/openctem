### Security: CTEM cycles read and write through their own repository, tenant-scoped on every child table

- The cycle endpoints and the cycle metrics status read no longer run SQL in the HTTP handler: every statement lives in the CTEM cycle repository and takes the caller's tenant, and both handler files leave the handler SQL ratchet.
- Removing an attacker profile from a cycle now reaches the link only through a cycle of the caller's tenant, and the linked-profile list joins the cycle on the tenant too; the link tables have no tenant column of their own.
- A malformed cycle id now gets the same answer as an unknown one (404 on reads, the existing 400 on state changes) instead of a server error. Response bodies are unchanged.
- Docs: server/tools/lint/tenantsql/README.md
