### Fixed: an AI application that signs in can now be allowed to do work

- The sign-in offer (the 401 challenge and both metadata documents) named reading scopes only, so an application that asks for what it is offered, such as a web or desktop connector, could never be allowed to change anything. It now offers reading and `mcp:write`, and a browser request that names no scope asks for the same. The consent page still decides: an application nobody vouches for starts at reading only, nothing goes beyond the person's rights or the organization's policy, and nothing is granted before Allow. A terminal sign-in that names no scope still only reads.
- A request that also asks for `offline_access` is no longer refused.
- **Upgrade note:** no action. Existing connections keep what they were allowed; to let one do work, connect it again.
- Docs: server/docs/architecture/mcp-authorization.md
