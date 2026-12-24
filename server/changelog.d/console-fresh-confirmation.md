### Changed: a security key confirms one named console action

- Console actions that always ask for a fresh confirmation (for example elevating the session, sign-in factors, approvals) now tell the security-key request which action it is for, and the answer covers that action. Administrators with a security key may be asked for it once more.
- The upgrade adds two empty columns to the console session table. No setting changes.
- Docs: server/docs/architecture/platform-console.md
