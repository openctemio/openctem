### Changed: Create ticket shows where the ticket goes and what Jira receives

- The dialog opens with the project and issue type the organization's rules choose, lists only projects tickets go to, each with its site, and shows the fields Jira would receive. A project without a published field mapping says **Full text**.
- One press creates the ticket, also below the create policy. A quiet line says that automations would not create it, and the audit entry stays.
- A finding that may not be sent shows the reason and, for a pentest finding, its campaign instead of a button that would fail. A finding that has a ticket shows it first. After a refusal by Jira the dialog stays open.
- The dialog works for people without `integrations:read`.
- New `GET /api/v1/findings/{id}/ticket-options` (`findings:write`, within the person's data scope). `POST /api/v1/findings/{id}/create-ticket` accepts `issue_type_id`.
- Docs: server/docs/architecture/ticketing-integration.md, server/docs/how-to/configure-jira-ticketing.md
