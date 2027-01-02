### Changed: an organization sets how many findings an AI application may change

- Three limits for each application and person, each a number or no limit: work on findings in an hour (default no limit), fix reports and re-checks in an hour (default 1,000) and all changes in a day (default 50,000). They replace the fixed 100 changes an hour and 500 a day for fix reports, re-checks and pentest drafts.
- `GET` and `PUT /api/v1/mcp-access/acts` carry `limits` and `limit_max`. A `PUT` without `limits` leaves them as they are. Administrators only, with a recent sign-in, audited.
- The limits count findings, not calls: a fix report of 200 findings counts 200. Pentest drafts count as work on findings.
- A change that a person confirms on our page is their own act and no longer counts.
- A refused call says how many are left and when all of it fits, and the person gets a notice. `about_connection` says what is left.
- Docs: server/docs/specs/ai-acts.md, server/docs/how-to/connect-your-ai-over-mcp.md
