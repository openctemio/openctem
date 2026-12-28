### Added: the steps to connect an AI, where you need them

- Settings, Outside AI apps (MCP), Connect first asks where your AI runs: in a ready-made application, in your own AI agent, or in a
  job without a person. It then shows only those steps, one open at a time, with values to copy. A step is ticked only when
  the server knows that it is done.
- Registering an application fills in the addresses of a program on your computer, explains an address the server would refuse
  while you type, and then shows the client id and what comes next. Who may not register gets a message to send.
- Before a key is made or an AI agent signs in, the page says how many assets it will see. At 0 it offers ways out that work
  for you. "Generate key" moved from the page header into the steps of a job.
- "It does not connect?" lists the messages you may see, each with what to do.
- A long command breaks only at its spaces, never inside an option or an address. The sensor install commands, the upgrade
  commands and the Tenable connector command follow the same rule.
- New read `GET /api/v1/mcp-access/my-reach` for every member: your own number only. `GET /api/v1/mcp-access/status` also says
  whether API keys, sign-in with a code and DPoP are on. API keys are refused on both.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md, server/docs/architecture/mcp-authorization.md,
  server/docs/architecture/authorization-matrix.md
