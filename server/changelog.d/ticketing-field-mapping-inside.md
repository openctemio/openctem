### Changed: field mapping lives inside Ticketing

- The "Ticket field mapping" item is gone from the settings menu, the settings home and the integrations hub. Ticketing is the one entry; searching "field mapping", "fields", "workflow" or "status" finds it, and "Field mapping" is a setting inside it.
- The Ticketing list shows Connection, State, Project and Mapping for each connection, with a Field mapping button. One mapping opens it, several open a menu with New mapping last (a sheet on a phone), none opens the create dialog with the site and default project filled in. A mapping for a project no ticket goes to is marked "Not used". Every page of connections and mappings is read, none is cut.
- The editor keeps its address; its back link says Ticketing and so does the page you land on after deleting a mapping. `/settings/integrations/ticketing/mappings` redirects to `/settings/integrations/ticketing` and keeps the query, so an old `?new=1&integration=...` link still opens the filled create dialog for a person who may change mappings.
- Who may open what does not change: Ticketing and every mapping need `integrations:read`, changes need `integrations:manage`, and the API still refuses a Reader.
- The mapping list page is gone, so its saved-view page key leaves the registry; views stored under it are kept in the database.
- Docs: server/docs/how-to/configure-jira-ticketing.md, server/docs/architecture/saved-views.md
