### Fixed: Okta and Google Workspace single sign-on set up from the console works

- An Okta or Google Workspace identity provider created in the console asked for Microsoft Graph's `User.Read` scope, and both providers stopped the sign-in with `invalid_scope`. Each provider now has its own default scopes: `openid email profile`, and Entra ID keeps `User.Read`. Providers saved before this change are repaired at sign-in: a Microsoft Graph scope is no longer sent to Okta or Google. No configuration change is needed.
- Docs: https://docs.openctem.io/identity/sso-oidc/ and https://docs.openctem.io/identity/sso-google/
