### Fixed: the organization switcher lists a suspended organization last, marked, and does not offer it

- The header organization switcher shows the same list as the sign-in picker: an organization a platform administrator suspended is listed last, marked "Suspended. Contact support.", and cannot be chosen (before: listed first, unmarked, and choosing it only gave a toast).
- `GET /api/v1/users/me/tenants` adds `organization_suspended` to each membership. It is display only: opening an organization is checked by the API as before.
- Docs: none (defect fix; the new field is described in the generated API reference)
