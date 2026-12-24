### Changed: target names in scans and runs follow the reader's data scope

- A person with a limited data scope sees, in scans, previews, approvals, runs, run logs and exports, the target names the inventory shows them, and how many more there are. Counts stay complete. The error texts and task logs of a run open when all its targets are in their scope.
- A scan's rule that chooses assets shows them the values of name, domain and address conditions the same way; the other conditions stay. A scan with something left out can be cloned only by people who see all of it.
- "Was this us?" answers them for hosts in their scope, otherwise "not recorded".
- Administrators and people with full data access see no difference. An API key counts as the person it belongs to.
- An API key that belongs to nobody gets no target names in these places, and `targets_hidden` in an export counts them. For complete exports, use a key of a person with full data access.
- Docs: server/docs/architecture/scan-run-names.md
