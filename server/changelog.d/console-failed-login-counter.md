### Security: console second-factor failures count atomically and never rewrite the administrator

- A refused authenticator code, security-key assertion or recovery code on the platform console (sign-in and step-up) is now counted in the database in one statement. Before, the count was read, increased in memory and written back, so failures sent at the same time counted once and the lockout after ten failures could be stayed under.
- The failure and the completed sign-in now write only the lockout columns. Before, they wrote back the whole administrator row read at the start of the request (role, active state, name, email), which could undo a role or active-state change another administrator made during that request.
- No migration, no configuration change.
- Docs: server/docs/architecture/platform-console.md (Security controls, "Second-factor lockout")
