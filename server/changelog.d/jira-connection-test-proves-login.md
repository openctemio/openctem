### Fixed: a good Jira connection test now proves the login

- **Upgrade note:** before this version, a good connection test on Jira Cloud did not prove the login. The test read the server information, which Jira Cloud answers to anybody, so a connection with a wrong e-mail or token could be shown as connected. **Test each Jira connection once after the upgrade** (**Test connection** in its menu). Until then an earlier result stays as it is; no data is changed.
- The test asks Jira who the account is. A wrong or expired e-mail or token, or an answer that is not an account, ends as "credentials refused".
- With a default project set, the test also checks that the account can see the project, create issues, add comments and move issues. A missing right keeps the connection connected and shows a warning that names it. When Jira does not answer about the rights, the connection says that they were not checked.
- Saving a new address, account or token ends what the last test proved: the connection counts as not tested, its last sync time is empty, and it is tested at once. This includes changes through the API; a test that fails turns the connection to an error. Saving other settings tests it again too. A connection that is turned off stays off.
- An Azure DevOps connection no longer counts as signed in when the answer names no user (a public organization answers 200 to anyone).
- Docs: server/docs/how-to/configure-jira-ticketing.md
