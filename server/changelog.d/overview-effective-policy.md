### Fixed: Security overview and Scope policy show the rules in force

- Security overview: when the platform enforces a scan approval mode, the page shows that mode as "Set by the platform" instead of the organization's own "off". The two-factor check follows the platform's two-factor floor. A policy that cannot be read is an error, not "off".
- Security overview: "default: default" and "always" are replaced by what the value means for that rule.
- Scope policy: a setting that Strict scan approval overrides says "In force now: ..." above its explanation.
- API: `switches[]` of `GET /api/v1/organization/security-overview` has an optional `source`.
- Docs: server/docs/architecture/security-overview.md
