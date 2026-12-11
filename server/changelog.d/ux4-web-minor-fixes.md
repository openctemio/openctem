### Fixed: smaller wrong labels, silent forms and missing reasons

- Vulnerabilities list: a missing CVSS score is no longer shown as 0.0 beside a Critical label.
- Threat intelligence, CVE lookup: an empty or malformed id is explained under the field and cleared when typing, not in toasts that stay on screen.
- Priority rules: a rule with no condition cannot be switched on (the switch is off with "Add a condition first"), and an untitled rule is named "Untitled rule" in its labels and confirmation.
- Compensating controls: the New control form shows what is wrong under the field (name, reduction range) and moves focus there; the list column is called "Stated reduction (reference)" since the percentage is shown for reference only.
- Pentest, New campaign: Next checks the step it is on and stays there with the errors beside the fields; the step is not ticked as done while its required fields are empty.
- Pentest, Team: the remove button names the person it removes, or says why it is off.
- Docs: none (corrections to labels, validation and reasons on existing pages)
