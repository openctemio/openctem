### Fixed: a first SAML sign-in that meets an account created at the same moment

- The account found on the second lookup now passes the same checks as one found on the first; a lookup that failed ends the sign-in instead of counting as "no account".
- When the same new person signs in twice at the same moment, one of the two may be refused; signing in again works.
- Docs: none (nothing to set)
