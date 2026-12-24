### Fixed: asking for a second approval says that it was sent, and waiting requests are visible

- After "Ask for approval" the console says that the request was sent and which platform owners can approve it now. The form that started the action closes without a red error line, and the reason typed there is carried over.
- A request that waits for an owner is listed on the console's Overview and marked with a number next to Approvals in the menu. The number is also shown in a read-only session, so the owner knows to elevate.
- `GET /api/v1/admin/overview` returns `requests.approvals_waiting` and `requests.approvals_oldest_pending_seconds`. Both are 0 for an administrator who can never approve. `GET /api/v1/admin/auth/validate` returns `approvals_waiting` when requests wait, so the number in the menu costs no extra request.
- Docs: server/docs/architecture/platform-console.md
