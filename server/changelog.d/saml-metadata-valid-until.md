### Fixed: the SAML service provider metadata no longer shows a two-day validUntil

- The SP metadata downloaded for an identity provider now carries a `validUntil` one year ahead instead of two days, so it no longer looks like SAML sign-in stops after two days. Entity ID, ACS URL and request settings are unchanged.
- Docs: server/docs/how-to/configure-entraid.md
