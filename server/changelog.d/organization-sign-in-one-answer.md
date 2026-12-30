### Changed: a refused organization sign-in gives one answer that says what to do

- A person whom an organization's identity provider signed in, but who cannot enter, now always reads: "You cannot sign in this way yet. If you have an account here, sign in with it, then link this sign-in under Account > Security. Otherwise ask your administrator." Before, the text depended on the account.
- OpenID Connect sign-in answers `403 ACCOUNT_LINK_REQUIRED` in place of `SSO_NOT_A_MEMBER` and `SSO_DIFFERENT_METHOD`. SAML returns to `/login?error=saml_ask_admin`. The reason is in the API log ("organization sign-in refused").
- An organization connection that is turned off now answers `404 SSO_NOT_CONFIGURED`, like one that was never set up. `SSO_PROVIDER_INACTIVE` is gone; the API log says which it was.
- A connection whose stored client secret cannot be read, for example after the encryption key was replaced, gives the same `404` in place of a server error. The console marks it "Needs client secret" where the connection is listed (`client_secret_unreadable`), and the API log holds the error.
- Docs: server/docs/how-to/configure-entraid.md
