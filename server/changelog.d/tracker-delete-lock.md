### Fixed: a tracker issue link made while its connection is being deleted is never lost

- Deleting a ticketing connection now locks the connection, counts its issue links and deletes it in one transaction. A link written at the same moment waits and is then counted, so the delete is refused instead of removing the new link with the connection.
- Docs: server/docs/architecture/ticketing-integration.md
