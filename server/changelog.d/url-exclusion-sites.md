### Changed: an exclusion of one site leaves its host out of web tools

- When a URL exclusion covers a whole site (a scheme or a port of a host), crawls, HTTP probes, screenshots, template and web application scans leave out the whole host. Path discovery still runs on its other sites, and port scans on the host. Runs may leave out more targets than before.
- An exclusion of a path keeps the host in scans. An HTTP probe follows no redirects on such a host. In a workflow the other hosts get their own jobs; a scan with one tool may probe other targets of the same job the same way. The run says so.
- The run and the preview list these targets with the exclusion. Someone who may not see exclusions reads only that part of the host is excluded.
- The dialog that adds an exclusion says how many more targets web tools leave out.
- API: `other_site` in the rules and `web_only` in the excluded targets of a run and a preview; `whole_site`, `site_targets` and `site_targets_sample` in `POST /scope/exclusions/bulk/preview`.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/web-surface.md
