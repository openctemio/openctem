### Fixed: SAML single sign-on appears on the sign-in page and counts for Require SSO

- An organization whose single sign-on is SAML now gets a "Continue with single sign-on" button on its sign-in page, and email-first discovery routes its verified domains to it.
- Require SSO accepts a SAML-only organization: an enabled SAML connection with an IdP entity id, SSO URL and certificate is a usable sign-in path. A disabled or incomplete connection is not listed.
- The public providers list answers a SAML connection as provider "saml" with its address key; an unknown organization still answers an empty list at the same cost.
- The console's SAML and identity provider forms now start new members as Viewer, the same default the server uses when none is given.
- Docs: server/docs/architecture/saml-sso.md, server/docs/architecture/sso-authentication.md
