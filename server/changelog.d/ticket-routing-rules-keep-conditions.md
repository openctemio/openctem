### Fixed: saving ticket routing rules keeps every condition

- The Routing rules dialog of a Jira connection shows the **Asset groups** condition of a rule and keeps it when the rules are saved. Before, saving the dialog removed that condition, so the rule matched findings of every asset group and their tickets went to its project.
- A condition that was not changed is stored back exactly as it was, including one written through the API as a single text value or one the dialog does not show.
- **Upgrade note:** check the rules that were meant for one asset group and add the group again where it is missing; a rule saved in the console before this version has lost it. The earlier rules are in the audit log: open the events `integration.updated` of the connection and read the value before the change of `config.ticketing.routing`.
- Docs: server/docs/how-to/configure-jira-ticketing.md
