### Fixed: a Jira "False Positive" or "Risk Accepted" no longer counts as a fix

- New Jira ticket mappings map each done status on its own, by its status id. Only a status whose name clearly means fixed ("Done", "Fixed", "Resolved") claims a fix. False Positive and Risk Accepted open a request that a second person approves, and a duplicate close only tells a person. A done status with an unclear name, such as "Closed", gets no rule until an administrator chooses what it means.
- Moving an issue to a done status that the mapping does not name changes nothing in OpenCTEM and leaves one note on the issue.
- Check now warns when a saved mapping counts every done status as a fix, when a done status has no rule, and when closing an issue would leave its resolution empty. Existing mappings keep working as saved: nothing changes until an administrator updates the mapping.
- OpenCTEM states go to their own Jira statuses when the workflow has them: a verified fix never goes to a False Positive or Risk Accepted status.
- Connections without a ticket mapping keep the built-in rules: a move to Done, Resolved or Closed in Jira still only claims a fix, and OpenCTEM verifies it with a retest or a reviewer before the finding closes. The inbound webhook dialog now says so and links to creating a ticket mapping.
- Each time a move to a status with no rule leaves a note on the issue, the audit log records it with the integration, the issue, the status and the outcome.
- Docs: server/docs/architecture/ticketing-integration.md (inbound status intents)
