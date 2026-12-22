### Fixed: creating Jira tickets and the issue picker work on Jira Cloud again

- Jira Cloud removed the issue search address the platform used (it answers 410), so no ticket could be created and the issue picker failed. The platform now uses the current search address and keeps the classic one for Jira Data Center, learning which one a site serves from its answers.
- A create whose answer is lost is looked for by its marker for a few seconds before it is reported as failed, because the new search is not instantly consistent; the next attempt looks again before it creates anything.
- The issue picker searches only the projects used for tickets.
- When Jira refuses the look-up or the create, the person sees a plain sentence with what to do instead of "internal server error".
- Docs: server/docs/architecture/ticketing-integration.md
