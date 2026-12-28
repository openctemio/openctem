### Fixed: a first SAML sign-in that meets an account created at the same moment

- The account found on the second lookup now passes the same checks as one found on the first; a lookup that failed ends the sign-in instead of counting as "no account".
- Two first sign-ins of the same person at once still both succeed.
- Docs: none (nothing to set)
