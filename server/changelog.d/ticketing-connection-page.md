### Added: a page for each ticketing connection

- The name of a Jira connection opens its page. It answers "Does it work?" line by line: login, rights in the default project, changes in both directions, the last ticket and the last problem. Each line has at most one button, its fix.
- What was not checked says so. When the login does not work, the lines behind it say that the login comes first.
- **Check now** tests the connection and updates the lines in place. When the login was not proven for 24 hours, the page checks once by itself for people who may manage integrations.
- The page lists the projects that tickets go to, with what Jira receives there (title only, key facts or full text) and the field mapping.
- The dialog for a new API token says under each field what is missing or wrong, in your language.
- People who may only read see every line and no button that changes something.
- Docs: server/docs/architecture/ticketing-integration.md
