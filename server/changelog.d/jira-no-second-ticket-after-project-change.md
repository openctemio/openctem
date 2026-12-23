### Fixed: a finding no longer gets a second Jira ticket when the default project changes

- When a finding already has a ticket from this connection in a project that is still used for tickets, creating a ticket for it again (without naming a project) returns that ticket instead of opening one in the new default project. A project named in the request, or a project no longer used for tickets, is not affected.
- A finding that already has two tickets gets the one in the project in use, otherwise the oldest.
- Docs: server/docs/architecture/ticketing-integration.md
