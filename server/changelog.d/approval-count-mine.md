### Fixed: the Approvals menu number counts only what you can decide

- The number on the Approvals menu entry counted every pending request of the
  organization, including your own and ones only somebody else can decide.
  It now counts the requests and group exceptions you can decide.
- The review queue also leaves out requests of an AI agent you gave the work
  to and, when your organization's policy says assignees may not approve,
  requests on findings assigned to you.
- `GET /api/v1/approvals?queue=review` returns the same number as `to_decide`.

Docs: server/docs/architecture/my-work.md
