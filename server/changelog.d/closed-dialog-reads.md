### Fixed: pages no longer read data for dialogs nobody has opened

- Roles, the team of a pentest campaign, the pentest finding editor, scan profiles, remediation suggestions and the dashboard editor asked for members, permissions, templates or the widget list for a dialog that was still closed. Each dialog now asks when it is first opened.
- Role details, members: changing a built-in role waits until the memberships are loaded, and a failed read shows an error with a retry instead of an empty list or "cannot be changed here". In an organization with more than 100 members the change no longer fails for people beyond the first 100.
- Docs: none (same dialogs, fewer requests)
