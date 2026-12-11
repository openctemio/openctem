### Fixed: a suspended organization says so to signed-in members, and the MCP page says when MCP is off

- A member who is signed in when the organization is suspended now sees "Organization suspended. Contact support." with Sign out, not "Can't reach the server" with a Retry that can never help. A test covers the gate for the 403 `ORGANIZATION_SUSPENDED` answer and keeps a real outage on the connection screen.
- Settings > AI assistants (MCP): while the organization's MCP switch is Off, a notice at the top says keys and connections are refused until it is turned on, with "Turn on in Policy" for an owner and "Ask an owner" for anyone else.
- Docs: none needed (in-app wording en and vi; no API change).
