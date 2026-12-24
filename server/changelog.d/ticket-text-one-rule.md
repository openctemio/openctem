### Changed: ticket text follows one masking rule

- The text sent to a ticket system now follows one rule in every place it appears: the ticket itself, its mapped fields, the title, description and findings table of a remediation task, comments and GitHub issues. Phone, identity and card numbers follow it too.
- Tickets that already exist are not changed and are not created again.
- Docs: server/docs/architecture/ticketing-integration.md
