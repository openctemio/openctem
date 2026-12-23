### Fixed: changing the directory of an identity provider no longer ends in a server error
- Saving another directory or address for an Entra ID or Okta connection without its client secret answered with a server error. It now says to enter the client secret again. The secret is still never carried over to another address.
- Docs: server/docs/architecture/sso-authentication.md#changing-an-identity-providers-issuer
