### Changed: the platform sets the least scan approval, never a lower one than the organization chose

- A platform administrator can require at least On, or Strict. The value that kept scan approval off
  for an organization is gone: when an owner chooses On or Strict, it applies. A stored `off`, and
  `off` sent by an older client, count as "The organization decides".
- Under a least mode of On, the organization's owner can now choose Strict on the settings page too.
- **Upgrade:** an organization that was kept off although its owner had chosen On or Strict stays off
  for 14 more days. Its owners are told at the upgrade and again three days before the end, in the app
  and by e-mail. In Settings > Scan approval an owner can apply the choice at once, or keep it off.
  Other organizations see no change.
- API: `choice_applies_at` in both scan approval settings responses gives that date; `off` is no
  longer a value of the platform policy.
- Docs: server/docs/architecture/scan-approval.md, server/docs/rfcs/RFC-073-scan-approval-governance.md
