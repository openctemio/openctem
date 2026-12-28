### Fixed: a member the organization asks for two-factor can finish a single sign-on with their own code

- A member with a personal address (under "allowed with two-factor") or an administrator from
  outside, who signs in through the organization's provider and whose provider confirms no second
  factor, now types the code of their own authenticator in place. Before, the page said "Two-factor
  setup did not finish" with a "Try again" that could not work.
- Without two-factor on the account the page offers the one next step: sign in once with email and
  password to set it up. An account without a password is told that an administrator can help
  (`MFA_NO_OWN_SIGN_IN`).
- No rule is looser: the code counts for this session and this organization only, never as the
  provider's proof ("SSO must prove two-factor"), and is audited.
- The Entra ID guide says how to make it send the second-factor claim for OpenID Connect; it does
  not by default.
- Docs: server/docs/architecture/user-two-factor-authentication.md, server/docs/how-to/configure-entraid.md
- Upgrade: migration `session_own_factor` adds `sessions.own_factor_at` and
  `user_mfa_challenges.session_id`.
