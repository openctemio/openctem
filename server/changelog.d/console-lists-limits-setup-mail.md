### Fixed: platform console lists end after 25 rows, Billing cannot change limits, a failed setup email goes unsaid

- **Sensors and content channels past the 25th row can be reached.** Both tables cut their rows into pages without showing the pager (a guard test now refuses a console table without one).
- **The Billing role can change an organization's limits and deny modules**, as the API already allowed. The Limits tab checked the permission to create a first owner instead of `platform.tenants.limits.write`.
- **Approving an access request says when the owner's setup email could not be sent**, as creating an organization by hand already did. The owner sets a password with "Forgot password" once email works.
- Docs: none (the console now does what `platform-permissions.md` says)
