### Removed: platform-wide Entra ID sign-in from environment variables

- The `SSO_ENTRA_*` environment variables are removed. An organization signs in only through the identity providers configured for it in the admin console. `GET /api/v1/auth/providers` no longer returns `sso_env_entra_enabled`.
- **Upgrade note:** the API refuses to start while any `SSO_ENTRA_*` variable is set. Before upgrading, add a Microsoft Entra ID identity provider to each organization that used it (Organizations, the organization, Sign-in), then unset the variables.
- Docs: server/docs/how-to/configure-entraid.md
