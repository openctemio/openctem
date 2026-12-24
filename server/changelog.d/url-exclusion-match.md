### Changed: URL exclusions compare the parts of a URL

- An exclusion of kind URL now compares scheme, host, port and normalized path. Everything it excluded before stays excluded; it may exclude more targets than before.
- An exclusion of `https://app.example.com/admin` now also covers what is under it (`/admin/users`, not `/administrator`), as the how-to says. `https://app.example.com` covers the whole site for that scheme and port. An entry with a query covers that query on that path only.
- A URL whose path cannot be read is left out when its host has a URL exclusion, and the run and the scope check give that reason.
- Crawls and template scans keep out of the path of a URL exclusion: it is a deny path of the job. A site a URL exclusion covers is no longer given to web tools as a target, and endpoints under an exclusion are recorded as excluded. The run lists what was left out.
- To keep every tool away from a host, exclude the host by its name. An exclusion of one URL keeps the rest of the site in scans and does not cover every way to reach that URL.
- An exclusion whose path starts with `*`, such as `https://app.example.com/*.pdf`, now takes the whole site off the target list of web tools for that scheme and port. To keep the rest of the site, write the start of the path, such as `https://app.example.com/files/*`. The run names the exclusion and says the same.
- A template scan of a host with an excluded path needs a sensor with a confined tool network, as it does for path exclusions. Without one, only that part of the scan is refused, and the message names the exclusion.
- Docs: server/docs/architecture/active-probe-gate.md, server/docs/architecture/web-surface.md, server/docs/how-to/mark-out-of-scope.md
