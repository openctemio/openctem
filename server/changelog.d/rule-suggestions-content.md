### Added: suggested detection rules and ticket field mappings

- Adding a detection rule now offers sensitive-information rules on top of the form: one that flags a web page showing host names under each internal domain of your assets (the parent domain of internal-scope names, with how many assets carry it), then one for names under .internal, .corp, .local, .lan or .intranet. Use fills the whole form; test it on a sample and save it yourself. Every one reads "Tighten: ...".
- Adding a ticket field mapping now offers the Jira projects your ticketing integrations already send findings to (the default project and each routing rule's project) that have no field mapping yet; Use fills the site and the project, you pick the issue type.
- A suggestion an organization rule (or an existing mapping) already covers is left out. Counts cover only the assets you may see.
- New read-only routes `GET /api/v1/rule-suggestions/content-rule` (`scans:content:read`) and `GET /api/v1/rule-suggestions/ticket-mapping` (`integrations:read`).
- Docs: server/docs/architecture/rule-suggestions.md
