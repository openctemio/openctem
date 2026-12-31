### Added: one code unlocks the platform console and confirms the action

- Suspending or lifting an organization, creating its first owner, making a new setup link and saving the platform's email settings from a read-only console session ask for one code in one dialog.
- `POST /api/v1/admin/auth/elevate` takes an optional `confirm {action, target}` (additive, contract v1). Only a fixed list of actions can be confirmed that way; the confirmation is single use, lasts one minute and is bound to its target.
- Upgrade: migration adds `admin_sessions.fresh_step_up_target` (nullable).
- Docs: server/docs/architecture/platform-console.md
