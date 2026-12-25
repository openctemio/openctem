### Changed: an exclusion of one site leaves its host out of web tools

- When a URL exclusion covers a whole site (a scheme or a port of a host), crawls, HTTP probes, screenshots, template and web application scans leave out the whole host. Path discovery still runs on its other sites, and port scans on the host. Runs may leave out more targets than before.
- An exclusion of a path keeps the host in scans. An HTTP probe follows no redirects on such a host. In a workflow the other hosts get their own jobs; a scan with one tool may probe other targets of the same job the same way. The run says so. The probe treats an exclusion such as `/*.pdf`, which covers no page it asks for, like that too.
- Screenshots, and probe tools declared by your own sensors, have no setting for redirects. The run says so when a path of a target's host is excluded.
- When you upgrade: a job created through the API that gives a web tool an address range is refused if an exclusion names a site or a path on one of its addresses. Name the addresses instead.
- The run and the preview list these targets with the exclusion. Someone who may not see exclusions reads only that part of the host is excluded.
- The dialog that adds an exclusion says how many more targets web tools leave out.
- API: `other_site` in the rules and `web_only` in the excluded targets of a run and a preview; `whole_site`, `site_targets` and `site_targets_sample` in `POST /scope/exclusions/bulk/preview`.
- Docs: server/docs/how-to/mark-out-of-scope.md, server/docs/architecture/web-surface.md
