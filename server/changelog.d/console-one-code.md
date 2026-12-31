### Added: one code unlocks the platform console and confirms the action

- Suspending or lifting an organization, creating its first owner, making a new setup link and saving the platform's email settings from a read-only console session ask for one code in one dialog.
- `POST /api/v1/admin/auth/elevate` takes an optional `confirm {action, target, nonce}` (additive, contract v1). Only a fixed list of actions can be confirmed that way; the confirmation is single use, lasts one minute and is bound to its target and to the dialog that asked, which sends the same value in the `X-Admin-Confirm` header with the action.
- A security key confirmation given while unlocking is for the action, target and dialog it named. Owner recovery asks for its own code.
- Upgrade: migration adds `admin_sessions.fresh_step_up_target` (nullable). Before going back to an older version, end the console sessions or wait one minute.
- Docs: server/docs/architecture/platform-console.md
