### Fixed: our own check results no longer come back from Jira as somebody's comment

- With "Import Jira comments to the timeline" on, a check result that OpenCTEM posted on a ticket came back into the finding's history as a comment "From Jira". Comments OpenCTEM posts are now recognized by the id Jira gives them and are not copied. If somebody edits one in Jira, the edited text is copied with that person's name.
- Copies of check results from before the update are no longer listed in the history. They stay stored.
- Migration `jira_own_comments`: one new, empty table.
- Docs: server/docs/architecture/ticketing-integration.md, "Our own comments"
