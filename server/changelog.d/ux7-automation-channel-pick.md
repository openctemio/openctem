### Fixed: an automation notification step picks its channel by name

- A Slack, Teams or webhook step in the automation builder offered only the kind and a raw JSON box; it passed validation only with the channel's internal id typed into the JSON. The step now has "Send to", listing the organization's configured channels of that kind by name (with "Add channel" when there is none), and stores the choice for the step; the JSON box stays for further settings. The kind picker is now labelled "Send by".
- Docs: server/docs/architecture/automations.md
