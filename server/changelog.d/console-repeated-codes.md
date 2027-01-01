### Changed: the platform console asks for the same code and reason less often

- While the five-minute step-up window is open, forms that the server accepts without a new code no longer show the code field. If the server refuses the save, the field appears and nothing typed is lost. Actions that need their own proof (suspend, account recovery, e-mail, sign-up and security-key settings, organization owner changes) ask every time, as before.
- The reason of a change starts with the reason given when unlocking, and can be edited. Reasons an organization sees are always typed.
- `GET /api/v1/admin/auth/validate` answers `step_up_until` (additive, contract v1). Permissions and what the server requires are unchanged.
- Docs: server/docs/architecture/platform-console.md
