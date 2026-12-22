### Fixed: a Jira connection with a wrong token is no longer shown as connected

- The Jira connection test now proves the login (it asks Jira who the account is) instead of reading the public server information, which Jira Cloud answers without a login. A wrong or expired e-mail or token, or an answer that is not an account, ends as "credentials refused". Connections saved earlier get their true state at their next test; no data migration.
- With a default project set, the test also checks that the account can see the project, create issues, add comments and move issues. A missing right keeps the connection connected and shows a warning that names it.
- Saving a new address, token or settings of a ticketing connection tests it again at once; a connection that is turned off stays off.
- An Azure DevOps connection no longer counts as signed in when the answer names no user (a public organization answers 200 to anyone).
