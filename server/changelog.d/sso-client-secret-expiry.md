### Added: warnings before the client secret of an identity provider expires
- The day a client secret expires can be entered with an Entra ID, Okta or Google Workspace connection. Owners are told 30, 7 and 1 days before and on expiry, in the app and by e-mail. A new secret starts over.
- Upgrade: migration `20261222190755_idp_client_secret_expiry` adds two empty columns to `tenant_identity_providers`. No existing row changes and the API need not stop.
- Docs: server/docs/architecture/sso-authentication.md#client-secret-expiry
