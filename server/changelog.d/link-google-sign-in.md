### Fixed: linking Google Workspace to an account with a password

- **Google Workspace:** a person with a password can link their organization's Google sign-in under Account > Security when Google does not say when they signed in. Their Google address must then be the address of the account. The audit log says which rule applied.
- **Sign in again** to confirm an action no longer signs the person out first. When the provider does not confirm a new sign-in, the page says so and what to do.
- The console's SAML setup says that people who already have a password cannot use SAML yet and should use OIDC.
- Texts for a sign-in that must be linked first say what to do with a password, without saying whether an account exists.
- Upgrade: no migration.
- Docs: server/docs/architecture/sso-authentication.md, server/docs/architecture/step-up-reauth.md, server/docs/how-to/configure-entraid.md
