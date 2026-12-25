### Fixed: after leaving an organization the console offers your other organizations

- Whoever left, was removed from or was suspended in the organization they had open saw "Can't reach the server" on every page. The console now says that they no longer have access, and offers their other organizations, their account and sign-out.
- The API answers these requests with the code `ORGANIZATION_ACCESS_DENIED` instead of `FORBIDDEN`. The status stays 403.
- Docs: none (a message in the console)
