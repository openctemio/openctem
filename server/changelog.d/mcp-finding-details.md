### Added: AI applications can read details and evidence of a finding, when you allow it

- A connected AI application could read only the title, severity and state of a finding, too little to judge whether it is real.
  An owner or administrator can now let verified applications also read the description, the place, the lines of code and the
  recorded requests, under Settings, Outside AI apps (MCP), Policy. It is off for every organization and needs a second factor.
- Each person decides on the consent page, for each application. People who are connected already have to connect again. The list
  of connections shows which ones read details, and it can be stopped without disconnecting.
- Login data, secrets, e-mail addresses and telephone numbers are removed first. What cannot be cleaned is left out, and the
  application is told why. A leaked secret gives only its place.
  Pentest, red team, bug bounty, incident and threat intelligence findings give no details here.
- At most 60 findings with details for each connection and hour, and 300 for each person and day
  (`MCP_FINDING_DETAILS_PER_HOUR`, `MCP_FINDING_DETAILS_PER_DAY`).
- Migration `20261226190000` adds one empty column to two small tables.
- Docs: server/docs/architecture/mcp-server.md

### Behaviour change: the typed reason of a priority is shared with AI applications only with the details

- When a person set the priority of a finding by hand, `explain_finding_priority` gave the reason they typed to every connected
  application and API key. It now says that a person set it, and gives the reason only to a connection that may read details.
- Docs: server/docs/architecture/mcp-server.md
