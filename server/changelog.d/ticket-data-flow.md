### Added: tickets show the data flow of a code finding

- A ticket for a code finding shows how the data gets from its source to the vulnerable line: one line per step with role, file, line and message, right after the location. Long flows show the most important steps and link to all of them in OpenCTEM. This applies to new Jira tickets and GitHub issues.
- Two new attributes in the ticket mapping: "finding.data_flow" and, for connections that send full data, "finding.data_flow_code" with the code of each step. Mappings that are already saved do not change; add the attribute to show the data flow there.
- Docs: server/docs/architecture/ticketing-integration.md
