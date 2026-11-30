### Changed: guided single sign-on setup in the platform console

- Organizations > the organization > Single sign-on starts with "Which identity provider does the organization use?": Microsoft Entra ID (recommended, SAML, no secret to store), Okta, Google Workspace, Other SAML or OIDC (advanced). An organization with SSO opens on the provider it uses.
- Each choice opens numbered steps with their real state: create the sign-in address, register it at the provider (metadata file, addresses and claims with copy buttons), import the provider's metadata (fills every field and shows the certificate expiry), turn on sign-in and save (shows when an owner's approval is pending), verify the email domain (the TXT record with a copy button), test sign-in (the SAML Login URL, or `/login?org=<slug>` for OIDC, which lists OIDC providers only), and optionally require single sign-on (its preconditions shown as checks).
- The manual IdP fields are folded under "Enter details by hand". The OIDC form lists the redirect URI and the `xms_edov` and `auth_time` claims with copy buttons.
- An administrator without the SSO permission sees the same steps, the saved values as text ("Not set" when empty) and, in place of each action, the role that can do it (or Elevate when their roles allow it), instead of empty disabled fields.
- No API change: the same endpoints, permission (`platform.tenants.sso.write`), step-up, audit and owner approval as before. Choosing a provider creates nothing.
- Docs: https://docs.openctem.io/identity/sso-entra-id/ (also server/docs/how-to/configure-entraid.md)
