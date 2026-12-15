### Security: tool and vulnerability catalog writes by id are tenant-scoped or removed

- Removed service methods that read or wrote a tool or a vulnerability catalog row by id alone and had no caller: the old tool update, delete, activate, deactivate and version update, the list by capability, and the vulnerability create, update, delete and lookup by CVE. The custom tool routes are unchanged.
- The tool repository now reads a tool by id only as the calling organization sees it (a platform tool or its own custom tool) and writes only the organization's own custom tool. Its unscoped by-id update, delete and bulk version update are gone, and the vulnerability catalog repository has no by-id write left.
- The tenant SQL guard now pins the size of its allowlist, so the list of statements that read or write a tenant row by id without the tenant can only shrink. No API, data or migration change.
- Docs: server/tools/lint/tenantsql/README.md
