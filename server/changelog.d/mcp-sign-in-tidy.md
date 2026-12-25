### Security: clearer and stricter sign-in for connected applications

- An application's published document is fetched from public addresses only, also where the installation allows private ranges for its own integrations.
- **Upgrade note:** if your installation allows a private range and an AI application publishes its document there, existing connections keep working and renewing, but nobody can connect it anew. An owner or administrator registers it under Settings, AI assistants (MCP), Applications, and gives it the client id shown there. The error page tells the person who tries.
- For application developers: when an authorization request has an error, an application that is neither registered by an organization nor on the platform's list of trusted hosts gets no error at its redirect address. The person sees an error page. Once the person has seen the request, the answer goes back as before, `access_denied` included.
- The warning that any program on the computer can receive the sign-in follows the address of the request, not the whole list of the application. Letters that show as blank are removed from application names.
- A shorter connection life applies to the next request.
- The audit log says why a connection ended, and records a real code or token presented without its proof (`mcp_grant.proof_refused`, one entry an hour for each; not when the server itself could not check). The person gets a notice when a used refresh token ends a connection.
- "Require proof of possession" says that API keys are not covered and offers to turn them off.
- Docs: docs/architecture/mcp-authorization.md, docs/rfcs/RFC-062-mcp-authorization.md
