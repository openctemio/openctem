### Added: suggested detection rules

- Adding a detection rule now offers sensitive-information rules on top of the form: one that flags a web page showing host names under each internal domain of your assets (the parent domain of internal-scope names, with how many assets carry it), then one for names under .internal, .corp, .local, .lan or .intranet. Use fills the whole form; test it on a sample and save it yourself. Every one reads "Tighten: ...".
- A suggestion an organization rule already keys on is left out. Counts cover only the assets you may see.
- New read-only route `GET /api/v1/rule-suggestions/content-rule`, gated by `scans:content:read`.
- Docs: server/docs/architecture/rule-suggestions.md
