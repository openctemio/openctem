### Fixed: a ticket field mapping made from a preset fits the Jira project

- A new ticket field mapping started from a preset no longer opens with errors for preset fields the project's create screen does not have (for example Priority, Labels, Due date, Assignee): those rows are left out and the problems list says which, as information.
- Required Jira fields whose name makes the meaning clear are filled in automatically, matching English and Vietnamese names in any case, with or without accents (severity / "Mức độ" with its options matched to severity levels, location, source, tool, affected system / "Hệ thống bị ảnh hưởng", due date). Such rows are marked "Suggested" until accepted or changed, and still go through the check. A field nothing matches stays a problem.
- The problems list offers "Remove this row" for a field that is not on the create screen and "Map this field" for a required field without a mapping; "Reload from Jira" fits the draft to the create screen again. The suggest endpoint accepts an optional unsaved `spec` and also returns the fitted spec and notes.
- Docs: server/docs/how-to/configure-jira-ticketing.md
