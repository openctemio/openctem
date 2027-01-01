### Fixed: component search finds a name with its version

- The search on the Components page understands `log4j-core 2.14.1`, `lodash@4.17.15`, `@scope/name@1.0`, `group:artifact` and `group:artifact:version`. A short version such as `4.17` finds every release below it. These searches used to say that no package matches.
- A CVE id in that search leads to the vulnerability's page.
- A search of signs alone, such as `:` or `@`, no longer lists every package.
Docs: server/docs/architecture/software-components.md
