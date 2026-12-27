### Added: encrypt the extra fields of old leaked accounts

- **Upgrade:** leaked accounts imported by an older version can hold extra fields in clear text in the database. The upgrade counts them and changes nothing. (The main leaked password is encrypted by the server at start, as before.) The number is in the server log at start, in `server doctor`, and in the console on the overview and under **System > Leaked credentials**.
- **Security:** there an administrator who made a backup encrypts them with one button. It works in batches, can be pressed again, is recorded in the admin audit log and sent to every administrator. It cannot be undone; delete older backups when they are no longer needed.
- The console's overview also counts live automations that ask the AI for an owner who may not.
- API: `GET /admin/settings/leaked-secret-storage/clear-fields` and `POST /admin/settings/leaked-secret-storage/encrypt`.
- Docs: server/docs/architecture/credential-leaks.md, server/docs/operations/diagnose-and-get-support.md, server/docs/specs/automation-ai-step.md
