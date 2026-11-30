### Security: wrong two-factor codes on account settings count toward the lockout

- A wrong authenticator or recovery code typed while turning two-factor off, getting new
  recovery codes or moving two-factor to a new authenticator now counts toward the account
  lockout and is audited (`auth.mfa_failed`, with the purpose), as a wrong code at sign-in
  already did. New recovery codes are refused while the account is locked.
- Docs: server/docs/architecture/user-two-factor-authentication.md
