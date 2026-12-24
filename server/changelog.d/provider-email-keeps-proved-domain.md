### Fixed: a changed address at Google, GitHub or Microsoft no longer takes an account off an organization's domain

- When an organization has proved an email domain, an account on it keeps its address when the sign-in provider sends a new one, unless the new address is on another domain of the same organization. Before, the account moved and left the organization's rules for that domain. The sign-in itself works as before. The same holds for another organization's single sign-on.
- Docs: server/docs/architecture/sso-authentication.md, server/docs/architecture/social-login-linking.md
