### Fixed: SSO sign-in and IdP logouts no longer spend the password sign-in limit

- The password sign-in limit (5 a minute per address) was shared by the SSO, OAuth and SAML sign-in routes and
  by the IdP's back-channel logout. One SSO sign-in spent two or three of the five, so the third person signing
  in from an office address in the same minute got `429`. An IdP sending more than five logouts a minute had
  them refused, and the sessions of disabled people stayed open.
- Password sign-in keeps its own 5 a minute. Each federated sign-in step now has its own 60 a minute per address,
  the back-channel logout has its own 120 a minute, and SAML metadata gets the general API limit.
- Docs: server/docs/architecture/sso-authentication.md (Rate limits of the sign-in routes)
