### Changed: the permissions for AI have new names, all starting with `ai:`

- The nine permissions for AI are now `ai:work:assign`, `ai:work:assign_own`, `ai:runs:read`, `ai:knowledge:read`, `ai:knowledge:manage`, `ai:settings:read`, `ai:settings:limit`, `ai:access:manage` and `ai:connections:manage`. Their names and descriptions in the list of permissions say what each allows.
- Upgrade note: nobody gains or loses a right. The old names are still accepted everywhere, API keys and roles keep working, and nothing has to be done after the upgrade or to go back to the previous release. A script that compares names in an answer should look for the new ones. One exception for AI agent accounts: they can no longer hold the two permissions that give work to AI.
- Docs: `server/docs/specs/ai-permission-names.md` (old and new names); the AI architecture pages and the authorization matrix use the new names.
