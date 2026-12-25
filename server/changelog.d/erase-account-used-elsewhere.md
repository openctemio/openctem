### Fixed: an organization no longer erases an account that others use

- **Erase personal data** on the Members page is refused when another organization has the person, had them before, or has an open invitation or join request for them. Before, only a current membership elsewhere stopped it, and the erase of an account cannot be undone. The answer is 409 `MEMBER_ERASE_NOT_ALLOWED`; it does not say which organization or which reason. The person can still delete the account themselves.
- Docs: server/docs/architecture/authorization-matrix.md, server/docs/rfcs/RFC-050-asset-access-model.md
