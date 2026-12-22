### Fixed: Jira settings offer the projects of the connection being edited

- With several Jira sites connected, **Configure** and **New field mapping** listed the projects of the first site whatever connection was edited. They now list the projects of their own connection.
- New `GET /api/v1/integrations/{id}/jira/projects` (`integrations:read`): the projects of one connection; 404 for another organization's connection or one that is not connected, 502 when Jira does not answer. `GET /api/v1/integrations/jira/projects` is unchanged.
- Docs: server/docs/how-to/configure-jira-ticketing.md
