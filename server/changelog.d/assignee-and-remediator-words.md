### Changed: assignee and remediator, the usual words

- The person a finding is assigned to is the "Assignee" ("Người xử lý") everywhere: on the finding, in filters, exports and approvals. It was "Fixer" on the finding and "Assigned to" in filters.
- The built-in roles Fixer and Fix lead are now called Remediator and Remediation lead ("Người khắc phục", "Trưởng nhóm khắc phục"). Their rights and their API values, `fixer` and `fix_lead`, are the same.
- The setting "Proof needed to close" says that someone other than the person who fixed it closes the finding, which is what it checks.
- Whose turn it is reads "Waiting for review", "Waiting for a fix", "Waiting for approval" or "No assignee yet".
- **Downloaded CSV:** the header of the findings file changes from "Assigned to" to "Assignee". A script that finds the column by that text needs the new name; the API still calls it `assigned_to`.
- In Vietnamese, the filter "Resolved by" is "Người giải quyết".
- The invitation page, a member's access report, the dialog that changes a role and the scan approval rules name built-in roles in your language.
- Docs: server/docs/specs/fixer-roles.md
