### Changed: connection errors from integrations, program sync and content sources are reported in fixed words

- A failed connection test, rule source test or sync, bug bounty program scope sync, ticket move and notification delivery now say what went wrong in one of a fixed set of sentences (could not connect, timed out, certificate not trusted, credentials refused, not found, rate limited, server error), instead of the underlying network error or the remote server's answer. The detail is in the server log.
- A URL whose host does not resolve and one whose host resolves to an address the platform does not connect to now get the same answer, in integration settings, rule sources and CI issuer key fetches.
- Docs: server/docs/architecture/error-responses.md
