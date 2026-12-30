### Fixed: an organization sign-in that is refused leaves nothing behind

- When an organization has no free seat, a new person who signs in through it no longer gets an account without a membership. Once a seat is free, the same person signs in normally, also over SAML.
- Several new people who sign in at the same moment no longer share the last free seat: one gets in.
- A person whom the organization does not let in is no longer linked to its sign-in.
- A person who waits for approval is told so at every SAML sign-in, not only at the first.
- If the database fails while a new person is admitted, the answer says that something went wrong instead of asking them to contact their administrator.
- Docs: server/docs/architecture/sso-authentication.md
