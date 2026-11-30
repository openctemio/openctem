### Fixed: the SAML service provider metadata no longer shows a two-day validUntil

- The SP metadata downloaded for an identity provider now carries a `validUntil` one year ahead instead of two days, so it no longer looks like SAML sign-in stops after two days. Entity ID, ACS URL and request settings are unchanged.
- Docs: SAML architecture and the Entra ID guide say that `validUntil` is the document's freshness, and that the identity provider's signing certificate is the date to watch.
