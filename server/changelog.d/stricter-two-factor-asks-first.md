### Added: know whom a two-factor rule touches before you save it

- Saving a stricter two-factor rule under Settings › Sign-in now asks first. It says how many people have to set it up, how many are not affected, how many cannot set it up here, and what ends.
- "See the people" opens Members with the new filter "Two-factor: not set up", for owners and administrators.
- A save that is stricter in one place and weaker in another asks one question with both parts.
- Choosing an organization that asks for two-factor in the organization switcher opens its set-up page.
- The console uses one Vietnamese name for two-factor authentication on every page.
- API: `two-factor-impact` also answers `people`; the member list takes `two_factor=to_do` with `rule` and `sso_require_mfa_evidence`.
- Docs: server/docs/specs/stricter-two-factor-rule.md

### Behaviour change: an owner cannot shut themselves out with a two-factor rule

- The API refuses a stricter two-factor rule that would refuse the session of the person who saves it (409 `TWO_FACTOR_SET_UP_YOURS_FIRST`). Set up your own second factor first, in the same dialog. Scripts that turn the rule on with such a session have to do the same.
- Docs: server/docs/specs/stricter-two-factor-rule.md
