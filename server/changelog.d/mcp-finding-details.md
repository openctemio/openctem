### Added: AI applications can read details and evidence of a finding, when you allow it

- A connected AI application could read only the title, severity and state of a finding, too little to judge whether it is real.
  An owner or administrator can now let verified applications also read the description, the place, the lines of code and the
  recorded requests, under Settings, Outside AI apps (MCP), Policy. It is off for every organization and needs a second factor.
- Each person decides on the consent page, for each application. People who are connected already have to connect again. The list
  of connections shows which ones read details, and it can be stopped without disconnecting.
- The newest 20 comments and steps of the history can be read too, without the names of people. Comments marked for the organization
  only are not sent; an application reads back only the ones it wrote through the same connection.
- Login data, secrets, e-mail addresses and telephone numbers are removed first. What cannot be cleaned is left out, and the
  application is told why and who can allow it. A leaked secret gives only its place.
  Pentest, red team, bug bounty, incident and threat intelligence findings give no details here.
- At most 3,600 findings with details for each person and hour (`MCP_FINDING_DETAILS_PER_HOUR`), all their
  connections together. Reaching it is in the audit log once an hour.
- Migration `20261226190000` adds one empty column to two small tables, `20261227185703` one empty column to the comments of findings.
  The API can keep running.
- Docs: server/docs/architecture/mcp-server.md
