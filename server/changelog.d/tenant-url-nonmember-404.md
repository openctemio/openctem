### Security: an organization you are not in answers like one that does not exist

- On every `/api/v1/tenants/{tenant}/...` route, a signed-in person who is not a member of the named organization, or who left it, got 403 "You are not a member of this tenant". An unknown organization got 404. The difference told any account which organization URLs exist. Both cases now get the same 404 "Tenant not found". A suspended member still gets 403.
- Docs: server/docs/architecture/authorization-matrix.md
