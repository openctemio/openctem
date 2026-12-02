### Fixed: the scan approval preview reads only usable workflows

- The New Scan approval preview counts a workflow's steps only when the workflow is the organization's own or a shared system template. Any other workflow id counts as a workflow without steps.
- Docs: server/docs/architecture/scan-approval.md
