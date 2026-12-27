### Fixed: pages no longer read data for dialogs nobody has opened

- Roles, the team of a pentest campaign, the pentest finding editor, scan profiles, remediation suggestions and the dashboard editor asked for members, permissions, templates or the widget list for a dialog that was still closed. Each dialog now asks when it is first opened.
- Role details: in an organization with more than 100 members, taking a built-in role from a person could fail with "This team role cannot be changed here". It now works for everybody with the role, up to 500 people; beyond that the page points to Members.
- Role details: when the people with a role could not be loaded, the page said "No members with this role". It now shows an error with a retry. The action to change a built-in role waits until the members are loaded and says so.
- Docs: none (the documented behavior is unchanged)
